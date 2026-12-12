import { createHash, randomBytes } from "node:crypto";
import { closeSync, openSync, rmSync, writeSync } from "node:fs";
import { request } from "node:https";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { guardedMkdir, guardedRename, logSwallowed } from "@cdas/core";
import type { PythonImage } from "./python-images.js";
import { chooseArtifact, type LockedFile, type LockedPackage, type LockPlan } from "./python-lock.js";
import { fileSha256 } from "./tree-digest.js";

/**
 * Dependency acquisition (pyinstalls.txt "Dependency installation"; user decisions 2026-10-21). CDAS itself, in Node, fetches
 * exactly the files a lockfile names; no container is ever networked and pip never runs online.
 * - Every request goes to an allowlisted host over HTTPS (TLS verified by Node, never disabled). Redirects are never followed
 *   automatically: each `Location` is resolved and checked against the same allowlist, protocol and port rules before it is
 *   requested, with a hop limit and loop detection. Artifact downloads may only touch artifact hosts; index metadata requests
 *   only index hosts.
 * - Every artifact's bytes are SHA-256 verified against the lockfile hash immediately after download; nothing unverified is
 *   ever returned. Earlier review artifacts and index responses are never read or reused.
 * - Lockfiles that record hashes but no URLs (Poetry, Pipfile.lock, requirements.txt) are completed through the index JSON API;
 *   only API entries whose SHA-256 is one of the locked hashes are used, so the index can point CDAS at a URL but never choose the
 *   bytes.
 * - Network use requires the `network_acquire` approval. Without it, packages requiring downloads are reported as needing
 *   network (NOT_PERFORMED), naming each package and why; CDAS never fetches silently.
 * - All or nothing: any failure leaves the status non-ACQUIRED, and no environment is built from a partial set.
 */

export const PYTHON_ACQUISITION_SCHEMA = "cdas.python_acquisition.v1";
export const DEFAULT_ARTIFACT_HOSTS: readonly string[] = ["files.pythonhosted.org"];
export const DEFAULT_INDEX_HOSTS: readonly string[] = ["pypi.org"];
export const MAX_REDIRECTS = 5;
const MAX_INDEX_JSON_BYTES = 32 * 1024 * 1024;
const SHA = /^[0-9a-f]{64}$/;
/** Artifact filenames become cache path components: one plain segment, no traversal. */
const SAFE_FILENAME = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;

export interface TransportResponse { status: number; location: string | null; body: Readable }
/** One HTTP GET with no redirect following. The default is Node's https client; tests inject their own. */
export type Transport = (url: URL, timeoutMs: number) => Promise<TransportResponse>;

export const httpsTransport: Transport = (url, timeoutMs) => new Promise((resolve, reject) => {
  if (url.protocol !== "https:") { reject(new Error(`refusing non-HTTPS request ${url.href}`)); return; }
  const req = request(url, { method: "GET", headers: { "user-agent": "cdas-python-acquire/1", accept: "*/*", "accept-encoding": "identity" }, timeout: timeoutMs, signal: AbortSignal.timeout(timeoutMs) },
    (res) => resolve({ status: res.statusCode ?? 0, location: typeof res.headers.location === "string" ? res.headers.location : null, body: res }));
  req.on("timeout", () => req.destroy(new Error(`no data for ${timeoutMs} ms`)));
  req.on("error", reject);
  req.end();
});

export interface AcquireOptions {
  /** Run-scoped scratch root; artifacts live at <cacheRoot>/python-acquisition/<run-id>/... and are never reused. */
  cacheRoot: string;
  /** The user's `python_execution.network_acquire` approval. */
  networkApproved: boolean;
  artifactHosts?: readonly string[];
  indexHosts?: readonly string[];
  transport?: Transport;
  timeoutMs?: number;
  maxArtifactBytes?: number;
  maxTotalBytes?: number;
}

export interface AcquiredArtifact {
  name: string;
  version: string;
  kind: "wheel" | "sdist";
  /** Best compatible wheel tag; null for an sdist (built later by the offline builder). */
  tag: string | null;
  filename: string;
  sha256: string;
  /** Verified local path in this acquisition's run-scoped scratch directory. */
  path: string;
  size: number;
  from_cache: false;
  /** Every URL requested for the bytes, first to last. */
  url_chain: string[];
}

export type AcquisitionStatus = "ACQUIRED" | "NOT_PERFORMED" | "INCONCLUSIVE";

export interface Acquisition {
  schema: typeof PYTHON_ACQUISITION_SCHEMA;
  status: AcquisitionStatus;
  lockfile: { path: string; sha256: string; format: string };
  python: string;
  artifacts: AcquiredArtifact[];
  /** Packages that need network acquisition the user has not approved, each with what is missing. */
  needs_network: string[];
  allowlist: { artifact_hosts: string[]; index_hosts: string[] };
  reasons: string[];
}

/** `refused` marks an allowlist or redirect-policy refusal: the answer cannot change on a second try, so it is never retried. */
type Fail = { ok: false; reason: string; refused?: true };
const fail = (reason: string): Fail => ({ ok: false, reason });
const refuse = (reason: string): Fail => ({ ok: false, reason, refused: true });

/** An allowlisted HTTPS URL: no credentials, default port only, host exactly on the list. */
export function checkUrl(raw: string, base: URL | undefined, hosts: readonly string[]): { ok: true; url: URL } | Fail {
  let u: URL;
  try { u = new URL(raw, base); } catch (e) { logSwallowed("python_acquire.check_url_failed", e, {}, "INFO");  return fail(`'${raw}' is not a valid URL`); }
  if (u.protocol !== "https:") return fail(`${u.href} is not HTTPS`);
  if (u.username !== "" || u.password !== "") return fail(`${u.origin} carries credentials`);
  if (u.port !== "") return fail(`${u.href} uses a non-default port`);
  const host = u.hostname.toLowerCase();
  if (!hosts.includes(host)) return fail(`host '${host}' is not on the allowlist (${hosts.join(", ")})`);
  return { ok: true, url: u };
}

interface Ctx {
  transport: Transport;
  timeoutMs: number;
}

/**
 * GET with manual redirects: every hop is validated against `hosts` before it is requested. `sink` consumes the final 200
 * body; the returned chain lists every URL requested.
 */
type Got<T> = { ok: true; value: T } | Fail;
async function getChecked<T>(ctx: Ctx, start: string, hosts: readonly string[], sink: (body: Readable) => Promise<Got<T>>): Promise<{ ok: true; value: T; chain: string[] } | Fail> {
  const first = checkUrl(start, undefined, hosts);
  if (!first.ok) return refuse(first.reason);
  let url = first.url;
  const chain = [url.href];
  for (let hop = 0; ; hop++) {
    let res: TransportResponse;
    try { res = await ctx.transport(url, ctx.timeoutMs); } catch (e) { logSwallowed("python_acquire.get_checked_failed", e);  return fail(`request to ${url.href} failed: ${(e as Error).message}`); }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      res.body.destroy();
      if (res.location === null) return fail(`${url.href} answered ${res.status} without a Location`);
      if (hop >= MAX_REDIRECTS) return refuse(`more than ${MAX_REDIRECTS} redirects starting at ${chain[0]!}`);
      const next = checkUrl(res.location, url, hosts);
      if (!next.ok) return refuse(`redirect from ${url.href} refused: ${next.reason}`);
      if (chain.includes(next.url.href)) return refuse(`redirect loop at ${next.url.href}`);
      url = next.url;
      chain.push(url.href);
      continue;
    }
    if (res.status !== 200) { res.body.destroy(); return fail(`${url.href} answered HTTP ${res.status}`); }
    let v: Got<T>;
    try { v = await sink(res.body); } catch (e) { logSwallowed("python_acquire.get_checked_failed_2", e);  res.body.destroy(); return fail(`reading ${url.href} failed: ${(e as Error).message}`); }
    if (!v.ok) { res.body.destroy(); return fail(`${url.href}: ${v.reason}`); }
    return { ok: true, value: v.value, chain };
  }
}

async function readCapped(body: Readable, max: number): Promise<Got<Buffer>> {
  const parts: Buffer[] = [];
  let n = 0;
  for await (const chunk of body) {
    const b = chunk as Buffer;
    n += b.length;
    if (n > max) return fail(`response is larger than ${max} bytes`);
    parts.push(b);
  }
  return { ok: true, value: Buffer.concat(parts) };
}

/** Stream to `tmp` while hashing; refuse above `max` bytes. */
async function download(body: Readable, tmp: string, max: number): Promise<Got<{ sha256: string; size: number }>> {
  const h = createHash("sha256");
  const fd = openSync(tmp, "wx");
  let n = 0;
  try {
    for await (const chunk of body) {
      const b = chunk as Buffer;
      n += b.length;
      if (n > max) return fail(`artifact is larger than the ${max}-byte limit`);
      h.update(b);
      writeSync(fd, b);
    }
  } finally { closeSync(fd); }
  return { ok: true, value: { sha256: h.digest("hex"), size: n } };
}

type Rec = Record<string, unknown>;
const obj = (x: unknown): Rec => (x !== null && typeof x === "object" && !Array.isArray(x) ? x as Rec : {});

/** Locked hashes -> filename and URL from the index JSON API (only entries whose hash is locked are kept). */
async function indexFiles(ctx: Ctx, pkg: LockedPackage, hosts: readonly string[]): Promise<{ ok: true; files: Map<string, { filename: string; url: string }> } | Fail> {
  const locked = new Set(pkg.files.map((f) => f.sha256));
  const keep = (urls: unknown[]): Map<string, { filename: string; url: string }> => {
    const m = new Map<string, { filename: string; url: string }>();
    for (const u of urls.map(obj)) {
      const sha = String(obj(u.digests).sha256 ?? "").toLowerCase();
      if (locked.has(sha) && typeof u.filename === "string" && typeof u.url === "string") m.set(sha, { filename: u.filename, url: u.url });
    }
    return m;
  };
  const api = `https://${hosts[0] ?? ""}/pypi/${encodeURIComponent(pkg.name)}/${encodeURIComponent(pkg.version)}/json`;
  const got = await getChecked(ctx, api, hosts, (b) => readCapped(b, MAX_INDEX_JSON_BYTES));
  if (!got.ok) return got;
  let urls: unknown;
  try { urls = obj(JSON.parse(got.value.toString("utf8"))).urls; } catch (e) { logSwallowed("python_acquire.keep_failed", e, {}, "INFO");  return fail(`${api} did not return JSON`); }
  if (!Array.isArray(urls)) return fail(`${api} has no file list`);
  const files = keep(urls);
  return { ok: true, files };
}

export async function acquireArtifacts(plan: LockPlan, img: PythonImage, opts: AcquireOptions): Promise<Acquisition> {
  const artifactHosts = (opts.artifactHosts ?? DEFAULT_ARTIFACT_HOSTS).map((h) => h.toLowerCase());
  const indexHosts = (opts.indexHosts ?? DEFAULT_INDEX_HOSTS).map((h) => h.toLowerCase());
  const ctx: Ctx = { transport: opts.transport ?? httpsTransport, timeoutMs: opts.timeoutMs ?? 120_000 };
  const maxArtifact = opts.maxArtifactBytes ?? 512 * 1024 * 1024;
  const maxTotal = opts.maxTotalBytes ?? 4 * 1024 * 1024 * 1024;
  const runRoot = join(opts.cacheRoot, "python-acquisition", randomBytes(16).toString("hex"));
  const partialDir = join(runRoot, ".partial");
  const artifacts: AcquiredArtifact[] = [];
  const needs: string[] = [];
  const reasons: string[] = [];
  let total = 0;

  for (const pkg of plan.packages) {
    const id = `${pkg.name} ${pkg.version}`;
    const bad = pkg.files.find((f) => !SHA.test(f.sha256));
    if (bad) { reasons.push(`${id}: locked hash '${bad.sha256}' is not a SHA-256`); continue; }
    const files: LockedFile[] = pkg.files.map((f) => f);
    let indexed = false;
    const fromIndex = async (): Promise<boolean> => {
      if (indexed) return true;
      const idx = await indexFiles(ctx, pkg, indexHosts);
      if (!idx.ok) { reasons.push(`${id}: index lookup failed: ${idx.reason}`); return false; }
      for (let i = 0; i < files.length; i++) {
        const f = files[i]!, hit = idx.files.get(f.sha256);
        if (hit === undefined) continue;
        if (f.filename !== null && f.filename !== hit.filename) { reasons.push(`${id}: ${plan.path} names hash ${f.sha256} '${f.filename}' but the index names it '${hit.filename}'`); return false; }
        files[i] = { filename: hit.filename, url: f.url ?? hit.url, sha256: f.sha256 };
      }
      indexed = true;
      return true;
    };
    const unnamed = files.filter((f) => f.filename === null).length;
    if (unnamed > 0) {
      if (!opts.networkApproved) { needs.push(`${id}: ${plan.path} locks ${unnamed} file hash(es) without filenames; CDAS must look them up at ${indexHosts.join(", ")} to choose the file for Python ${img.python}`); continue; }
      if (!(await fromIndex())) continue;
    }
    // Hashes the index does not list (yanked, deleted) stay unnamed and cannot be chosen.
    const choice = chooseArtifact({ ...pkg, files: files.filter((f) => f.filename !== null) }, img);
    if (!choice.ok) { reasons.push(choice.reason); continue; }
    const f = choice.file;
    if (!SAFE_FILENAME.test(f.filename) || f.filename.includes("..")) { reasons.push(`${id}: artifact filename '${f.filename}' is not a plain file name`); continue; }

    if (!opts.networkApproved) { needs.push(`${id}: ${f.filename} must be downloaded from ${artifactHosts.join(", ")}`); continue; }
    let url = f.url;
    if (url === null) {
      if (!(await fromIndex())) continue;
      url = files.find((x) => x.sha256 === f.sha256)?.url ?? null;
      if (url === null) { reasons.push(`${id}: the index lists no download location for ${f.filename} (${f.sha256})`); continue; }
    }

    try { guardedMkdir("python_acquire.partial_mkdir", partialDir); } catch (e) { reasons.push(`${id}: ${f.filename}: ${(e as Error).message}`); continue; }
    // CORRECTION: a download that fails or hashes wrongly is most often cut short, so it is tried once more before it is rejected.
    let tmp = "";
    let got: Awaited<ReturnType<typeof getChecked<{ sha256: string; size: number }>>> | null = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      tmp = join(partialDir, randomBytes(8).toString("hex"));
      got = await getChecked(ctx, url, artifactHosts, (b) => download(b, tmp, Math.min(maxArtifact, maxTotal - total)));
      if (got.ok && got.value.sha256 === f.sha256) break;
      rmSync(tmp, { force: true });
      if (!got.ok && got.refused === true) break;
      if (attempt === 0) logSwallowed("python_acquire.download_corrected", new Error(`${id}: ${f.filename} ${got.ok ? "hashed wrongly" : `failed (${got.reason})`}; downloading it once more`), {}, "INFO");
    }
    if (got === null || !got.ok) { reasons.push(`${id}: ${f.filename}: ${got === null ? "no download was attempted" : got.reason}`); continue; }
    if (got.value.sha256 !== f.sha256) {
      reasons.push(`HASH_MISMATCH: ${id}: ${f.filename} from ${got.chain[got.chain.length - 1]!} hashes to ${got.value.sha256} after two downloads, but ${plan.path} locks ${f.sha256}; the bytes were discarded`);
      continue;
    }
    const dir = join(runRoot, f.sha256);
    const path = join(dir, f.filename);
    try {
      rmSync(dir, { recursive: true, force: true });
      guardedMkdir("python_acquire.run_artifact_mkdir", dir);
      guardedRename("python_acquire.run_artifact_publish", tmp, path);
    } catch (e) { reasons.push(`${id}: ${f.filename}: could not be stored in this run's acquisition directory: ${(e as Error).message}`); continue; }
    if (fileSha256(path) !== f.sha256) { rmSync(dir, { recursive: true, force: true }); reasons.push(`HASH_MISMATCH: ${id}: ${f.filename} changed while being stored`); continue; }
    total += got.value.size;
    artifacts.push({ name: pkg.name, version: pkg.version, kind: choice.kind, tag: choice.tag, filename: f.filename, sha256: f.sha256, path, size: got.value.size, from_cache: false, url_chain: got.chain });
  }

  if (needs.length) reasons.unshift(`network acquisition is needed for ${needs.length} package(s) and python_execution.network_acquire was not approved; nothing was downloaded for them`);
  const status: AcquisitionStatus = reasons.some((r) => !r.startsWith("network acquisition is needed")) ? "INCONCLUSIVE" : needs.length ? "NOT_PERFORMED" : "ACQUIRED";
  if (status !== "ACQUIRED") rmSync(runRoot, { recursive: true, force: true });
  return {
    schema: PYTHON_ACQUISITION_SCHEMA, status, lockfile: { path: plan.path, sha256: plan.sha256, format: plan.format }, python: img.python,
    artifacts: status === "ACQUIRED" ? artifacts : [], needs_network: needs, allowlist: { artifact_hosts: artifactHosts, index_hosts: indexHosts }, reasons,
  };
}
