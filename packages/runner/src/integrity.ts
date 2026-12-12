import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { DEFAULT_LIMITS, hashJson, sha256Hex, type Limits, logSwallowed } from "@cdas/core";

/**
 * Stage 9d pre-execution dependency integrity gate (user decisions D8, D9; review corrections R1, R3). Every file the sandbox would
 * load from a `node_modules` directory is compared, byte for byte, with the package tarball the lockfile names: the tarball is found
 * OFFLINE in the local npm cache by its lockfile integrity (sha512), its own digest is re-verified, it is extracted in memory, and
 * every installed file must equal its tarball entry (modified, extra and missing files are all mismatches). Lockfile hashes alone are
 * never sufficient: the loaded files themselves are verified.
 *
 * The lockfile-named npm-cache tarball is the comparison baseline. A missing tarball yields BASELINE_UNAVAILABLE.
 * Dependency staging requires VERIFIED or VERIFIED_EMPTY; `createWorkspace`
 * refuses a node_modules file that this record does not cover with the same hash, so there is no route around the gate.
 *
 * A VERIFIED record is a CDAS preflight about the dependency files CDAS copied. It never implies that the application detects
 * tampering itself.
 */

export const DEPENDENCY_INTEGRITY_SCHEMA = "cdas.dependency_integrity.v1";
export const INTEGRITY_NOTE = "CDAS pre-execution preflight over the dependency files copied into the sandbox. VERIFIED means each file equals its "
  + "lockfile-named tarball entry from the local npm cache; it never implies the application has its own integrity protection, and it says nothing "
  + "about whether the published package is benign (malware/SCA scanning is Stage 11).";

const MAX_TARBALL_BYTES = 256 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 1024 * 1024 * 1024;

export type PackageStatus = "VERIFIED" | "MISMATCH" | "UNAVAILABLE";
export interface IntegrityMismatch { path: string; kind: "modified" | "extra" | "missing" | "not_a_file"; expected_sha256: string | null; actual_sha256: string | null }
export interface PackageIntegrity {
  to: string;
  /** The lockfile entry that names this workspace position (the position, not the physical location, is what the lockfile describes). */
  lock_key: string | null;
  /** True when the copied directory physically lives outside the reviewed tree (junction or shared install); its content is still verified. */
  source_outside_tree: boolean;
  name: string | null;
  version: string | null;
  integrity: string | null;
  status: PackageStatus;
  reason: string | null;
  files_verified: number;
  mismatches: IntegrityMismatch[];
}
export interface DependencyIntegrity {
  schema: typeof DEPENDENCY_INTEGRITY_SCHEMA;
  status: "VERIFIED" | "VERIFIED_EMPTY" | "MISMATCH" | "BASELINE_UNAVAILABLE";
  baseline: "NPM_CACHE_TARBALL" | "NONE";
  npm_cache: string | null;
  lockfile: { path: string; sha256: string; lockfile_version: number | null } | null;
  packages: PackageIntegrity[];
  verified_files: number;
  verified_files_digest: string;
  alerts: string[];
  note: string;
}
/** The record plus the verified workspace files (rel path -> sha256) that `createWorkspace` checks every node_modules file against. */
export interface IntegrityResult { record: DependencyIntegrity; files: ReadonlyMap<string, string> }

export const integrityAllowsExecution = (r: DependencyIntegrity): boolean => r.status === "VERIFIED" || r.status === "VERIFIED_EMPTY";

/** Where npm keeps its cache when nothing else says so: `npm_config_cache`, else the npm default for the platform. */
export function defaultNpmCache(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env.npm_config_cache ?? env.NPM_CONFIG_CACHE;
  const runRoot = env.CDAS_TEST_RUN_ROOT;
  const tempCaches = runRoot
    ? [dirname(runRoot), dirname(dirname(runRoot))].map((d) => resolve(d, "npm-cache").toLowerCase())
    : [];
  const isTempOverride = Boolean(
    configured &&
      ((env.CDAS_TEMP_DIR && resolve(configured).toLowerCase().startsWith(resolve(env.CDAS_TEMP_DIR).toLowerCase())) ||
        tempCaches.includes(resolve(configured).toLowerCase())),
  );
  if (configured && !isTempOverride && existsSync(join(configured, "_cacache"))) return configured;
  if (process.platform === "win32") return join(env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local"), "npm-cache");
  return join(homedir(), ".npm");
}

interface LockEntry { version?: string; resolved?: string; integrity?: string; link?: boolean }
interface Lock { path: string; sha256: string; version: number | null; packages: Record<string, LockEntry> | null }

function readLock(root: string): Lock | null {
  for (const name of ["npm-shrinkwrap.json", "package-lock.json"]) {
    const p = join(root, name);
    if (!existsSync(p)) continue;
    const bytes = readFileSync(p);
    let json: { lockfileVersion?: number; packages?: Record<string, LockEntry> };
    try { json = JSON.parse(bytes.toString("utf8")) as typeof json; } catch (e) { logSwallowed("integrity.read_lock_failed", e, {}, "INFO");  return { path: name, sha256: sha256Hex(bytes), version: null, packages: null }; }
    return { path: name, sha256: sha256Hex(bytes), version: typeof json.lockfileVersion === "number" ? json.lockfileVersion : null, packages: json.packages && typeof json.packages === "object" ? json.packages : null };
  }
  return null;
}

/** Minimal ustar/pax/GNU reader: regular files only (npm extracts files and directories, never links). Paths lose their first segment. */
export function untarFiles(tar: Buffer, _limits: Limits = DEFAULT_LIMITS): Map<string, Buffer> | string {
  const out = new Map<string, Buffer>();
  let off = 0;
  let longName: string | null = null;
  let paxPath: string | null = null;
  let total = 0;
  const str = (b: Buffer): string => { const z = b.indexOf(0); return (z < 0 ? b : b.subarray(0, z)).toString("utf8"); };
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((x) => x === 0)) break;
    const sizeField = str(h.subarray(124, 136)).trim();
    if (!/^[0-7]*$/.test(sizeField)) return `tar header at ${off} has an unreadable size field`;
    const size = sizeField === "" ? 0 : parseInt(sizeField, 8);
    const type = String.fromCharCode(h[156]!);
    const body = tar.subarray(off + 512, off + 512 + size);
    if (body.length !== size) return `tar entry at ${off} is truncated`;
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === "L") { longName = str(body); continue; }
    if (type === "x") {
      const m = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(body.toString("utf8"));
      paxPath = m ? m[1]! : null;
      continue;
    }
    if (type === "g") continue;
    const prefix = str(h.subarray(345, 500));
    const name = paxPath ?? longName ?? (prefix ? `${prefix}/${str(h.subarray(0, 100))}` : str(h.subarray(0, 100)));
    paxPath = null;
    longName = null;
    if (type !== "0" && type !== "\0" && type !== "7") continue; // directories; links are never extracted by npm
    const parts = name.replace(/\\/g, "/").split("/").filter((s) => s !== "" && s !== ".");
    if (parts.some((s) => s === "..")) return `tar entry escapes its package: ${JSON.stringify(name)}`;
    const rel = parts.slice(1).join("/");
    if (rel === "") continue;
    total += size; // packages are libraries: no per-file size limit, only the total unpacked cap below
    if (total > MAX_UNPACKED_BYTES) return `tarball unpacks to more than ${MAX_UNPACKED_BYTES} bytes`;
    out.set(rel, Buffer.from(body));
  }
  return out;
}

/** The cache content path for an `sha512-<base64>` integrity (cacache content-v2 layout), or the reason there is none. */
function cachePath(cache: string, integrity: string): { path: string; hex: string } | string {
  const sri = integrity.trim().split(/\s+/).find((x) => x.startsWith("sha512-"));
  if (sri === undefined) return `lockfile integrity '${integrity.slice(0, 40)}' has no sha512 digest (sha1 alone is not accepted)`;
  const hex = Buffer.from(sri.slice("sha512-".length), "base64").toString("hex");
  if (hex.length !== 128) return "lockfile sha512 integrity is malformed";
  return { path: join(cache, "_cacache", "content-v2", "sha512", hex.slice(0, 2), hex.slice(2, 4), hex.slice(4)), hex };
}

/** Lists installed files of one package dir; nested node_modules children are returned separately (each is its own package). */
function listInstalled(dir: string): { files: string[]; nested: string[]; problems: IntegrityMismatch[] } {
  const files: string[] = [];
  const nested: string[] = [];
  const problems: IntegrityMismatch[] = [];
  const walk = (rel: string): void => {
    for (const name of readdirSync(join(dir, rel)).sort()) {
      const r = rel ? `${rel}/${name}` : name;
      const st = lstatSync(join(dir, r));
      if (st.isSymbolicLink()) { problems.push({ path: r, kind: "not_a_file", expected_sha256: null, actual_sha256: null }); continue; }
      if (st.isDirectory()) {
        if (rel === "" && name === "node_modules") {
          for (const child of readdirSync(join(dir, r)).sort()) {
            if (child.startsWith("@") && lstatSync(join(dir, r, child)).isDirectory()) for (const s of readdirSync(join(dir, r, child)).sort()) nested.push(`${child}/${s}`);
            else nested.push(child);
          }
          continue;
        }
        walk(r);
      } else if (st.isFile()) files.push(r);
      else problems.push({ path: r, kind: "not_a_file", expected_sha256: null, actual_sha256: null });
    }
  };
  walk("");
  return { files, nested, problems };
}

export interface IntegrityInput {
  /** Absolute root of the reviewed tree (its lockfile is the source of package identities). */
  root: string;
  /** Package directories the workspace will copy (`from` absolute real dir, `to` workspace-relative `node_modules/...`). */
  packages: readonly { from: string; to: string }[];
  /** npm cache directory; default `defaultNpmCache()`. */
  npmCache?: string | undefined;
  limits?: Limits | undefined;
}

export function verifyDependencyIntegrity(input: IntegrityInput): IntegrityResult {
  const limits = input.limits ?? DEFAULT_LIMITS;
  const cache = input.npmCache ?? defaultNpmCache();
  const alerts: string[] = [];
  const files = new Map<string, string>();
  const packages: PackageIntegrity[] = [];
  const realRoot = realpathSync.native(input.root);
  const lock = readLock(input.root);
  if (lock !== null && lock.packages === null) alerts.push(`LOCKFILE_UNUSABLE: ${lock.path} has no 'packages' map (lockfileVersion ${lock.version ?? "unknown"}; v1 lockfiles are not supported): no package can be verified`);
  const cacheOk = existsSync(cache) && statSync(cache).isDirectory();
  if (input.packages.length > 0 && !cacheOk) alerts.push(`NPM_CACHE_UNAVAILABLE: '${cache}' does not exist; CDAS never downloads, so no tarball baseline is available`);

  const verifyPackage = (from: string, to: string, lockKey: string | null, outside: boolean): void => {
    const rec: PackageIntegrity = { to, lock_key: lockKey, source_outside_tree: outside, name: null, version: null, integrity: null, status: "UNAVAILABLE", reason: null, files_verified: 0, mismatches: [] };
    packages.push(rec);
    const inst = listInstalled(from);
    for (const n of inst.nested) verifyPackage(join(from, "node_modules", ...n.split("/")), `${to}/node_modules/${n}`, lockKey === null ? null : `${lockKey}/node_modules/${n}`, outside);
    const entry = lockKey === null || lock?.packages == null ? undefined : lock.packages[lockKey];
    if (lockKey === null) { rec.reason = `workspace position '${to}' is not a node_modules path the lockfile can name`; return; }
    if (lock === null) { rec.reason = "no package-lock.json or npm-shrinkwrap.json in the reviewed tree"; return; }
    if (entry === undefined) { rec.reason = `the lockfile has no entry '${lockKey}'`; return; }
    rec.name = lockKey.slice(lockKey.lastIndexOf("node_modules/") + "node_modules/".length);
    rec.version = entry.version ?? null;
    rec.integrity = entry.integrity ?? null;
    if (entry.link === true || entry.integrity === undefined) { rec.reason = `the lockfile entry has no integrity (${entry.link === true ? "link" : entry.resolved ?? "git/file/unknown source"}): there is no tarball baseline`; return; }
    if (!cacheOk) { rec.reason = "the npm cache is unavailable"; return; }
    const cp = cachePath(cache, entry.integrity);
    if (typeof cp === "string") { rec.reason = cp; return; }
    if (!existsSync(cp.path)) { rec.reason = `the tarball (${entry.integrity.slice(0, 24)}...) is not in the local npm cache; CDAS never downloads`; return; }
    const size = statSync(cp.path).size;
    if (size > MAX_TARBALL_BYTES) { rec.reason = `the cached tarball is larger than ${MAX_TARBALL_BYTES} bytes`; alerts.push(`LIMIT: ${to}: ${rec.reason}`); return; }
    const tgz = readFileSync(cp.path);
    if (createHash("sha512").update(tgz).digest("hex") !== cp.hex) {
      rec.reason = "the cached tarball does not match its own integrity digest (corrupt or altered cache entry)";
      alerts.push(`CACHE_TARBALL_CORRUPT: ${to}: ${rec.reason}`);
      return;
    }
    let tar: Buffer;
    try { tar = gunzipSync(tgz, { maxOutputLength: MAX_UNPACKED_BYTES + 1024 * 1024 }); } catch (e) { logSwallowed("integrity.verify_package_failed", e);  rec.reason = `the cached tarball cannot be decompressed (${(e as Error).message})`; return; }
    const entries = untarFiles(tar, limits);
    if (typeof entries === "string") { rec.reason = `the cached tarball cannot be read (${entries})`; return; }
    const want = new Map([...entries].map(([p, b]) => [p, sha256Hex(b)]));
    const mismatches: IntegrityMismatch[] = inst.problems.map((p) => ({ ...p, path: `${to}/${p.path}` }));
    const ok = new Map<string, string>();
    for (const f of inst.files) {
      const abs = join(from, ...f.split("/"));
      const actual = sha256Hex(readFileSync(abs));
      const expected = want.get(f);
      if (expected === undefined) mismatches.push({ path: `${to}/${f}`, kind: "extra", expected_sha256: null, actual_sha256: actual });
      else if (expected !== actual) mismatches.push({ path: `${to}/${f}`, kind: "modified", expected_sha256: expected, actual_sha256: actual });
      else ok.set(`${to}/${f}`, actual);
    }
    const installed = new Set(inst.files);
    for (const [p, h] of want) if (!installed.has(p)) mismatches.push({ path: `${to}/${p}`, kind: "missing", expected_sha256: h, actual_sha256: null });
    rec.mismatches = mismatches.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    if (mismatches.length > 0) { rec.status = "MISMATCH"; rec.reason = `${mismatches.length} file(s) differ from the lockfile-named tarball`; return; }
    rec.status = "VERIFIED";
    rec.files_verified = ok.size;
    for (const [p, h] of ok) files.set(p, h);
  };

  for (const p of [...input.packages].sort((a, b) => (a.to < b.to ? -1 : a.to > b.to ? 1 : 0))) {
    if (!isAbsolute(p.from)) throw new Error(`verifyDependencyIntegrity: package source must be absolute: ${p.from}`);
    const real = realpathSync.native(p.from);
    const rel = relative(realRoot, real).replace(/\\/g, "/");
    const inside = rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
    // The lockfile describes the layout the program loads, so the key is the workspace position the files are copied to.
    verifyPackage(real, p.to, /^node_modules\/(@[^/]+\/)?[^/@][^/]*$/.test(p.to) ? p.to : null, !inside);
  }
  packages.sort((a, b) => (a.to < b.to ? -1 : a.to > b.to ? 1 : 0));
  const status: DependencyIntegrity["status"] = packages.length === 0 ? "VERIFIED_EMPTY"
    : packages.some((p) => p.status === "MISMATCH") ? "MISMATCH"
      : packages.some((p) => p.status === "UNAVAILABLE") ? "BASELINE_UNAVAILABLE" : "VERIFIED";
  if (status === "MISMATCH") alerts.push(`DEPENDENCY_MISMATCH: ${packages.filter((p) => p.status === "MISMATCH").map((p) => p.to).join(", ")} differ from their lockfile-named tarballs; execution is refused`);
  if (status === "BASELINE_UNAVAILABLE") alerts.push(`INTEGRITY_BASELINE_UNAVAILABLE: ${packages.filter((p) => p.status === "UNAVAILABLE").length} package(s) have no verifiable baseline; execution is refused and every runtime case is NOT_PERFORMED`);
  const sortedFiles = [...files.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return {
    record: {
      schema: DEPENDENCY_INTEGRITY_SCHEMA, status, baseline: status === "VERIFIED" ? "NPM_CACHE_TARBALL" : "NONE",
      npm_cache: input.packages.length > 0 ? cache : null,
      lockfile: lock === null ? null : { path: lock.path, sha256: lock.sha256, lockfile_version: lock.version },
      packages, verified_files: sortedFiles.length, verified_files_digest: hashJson(sortedFiles),
      alerts, note: INTEGRITY_NOTE,
    },
    files,
  };
}
