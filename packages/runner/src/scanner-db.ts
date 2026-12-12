import { existsSync, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { canonicalJson, DEFAULT_LIMITS, defaultLogger, sha256Hex, type Clock, type Limits, logSwallowed, readJsonBounded } from "@cdas/core";
import { discoverDocker, dockerExec, dockerStream, type DockerCli } from "./docker.js";
import { containerName, removeVerified, type SandboxMount } from "./sandbox.js";
import { treeDigest } from "./tree-digest.js";
/**
 * Scanner vulnerability databases (Stage 11 production path, user decision 2026-10-21).
 *
 * The boundary: a scanner's own updater runs in a SEPARATE container that HAS outbound network access but has NO reviewed
 * repository mounted (only an empty CDAS database directory, an empty scratch directory and, for osv-scanner, CDAS-generated seed
 * lockfiles). The scan itself runs in the normal sandbox with `--network none` and the database mounted read-only at /opt/cdas-db.
 * Reviewed code and network access therefore never meet in one container.
 *
 * Each review downloads fresh database files into its own run directory. No database from a prior review is read or reused.
 */

export const SCANNER_DB_SCHEMA = "cdas.scanner_db.v1";
export const SCANNER_DB_MOUNT = "/opt/cdas-db" as const;

export type ScannerDbTool = "trivy" | "osv-scanner" | "dependency-check";
export const SCANNER_DB_TOOLS: readonly ScannerDbTool[] = ["trivy", "osv-scanner", "dependency-check"];

/** OSV ecosystems CDAS downloads. A scanned package from any other ecosystem has no local database: its result is INCONCLUSIVE. */
// ConanCenter is absent on purpose: OSV publishes no ConanCenter database (all.zip returns 404, checked 2026-10-21), so conan.lock
// dependencies are reported INCONCLUSIVE by the coverage check rather than scanned against nothing.
export const OSV_DB_ECOSYSTEMS = ["Go", "Maven", "NuGet", "Packagist", "PyPI", "RubyGems", "crates.io", "npm"] as const;

/**
 * Seed lockfiles for the osv-scanner updater: one public package per ecosystem, so the updater downloads every ecosystem database
 * without seeing anything from the reviewed repository. Fixed content; nothing here is derived from the review subject.
 */
export const OSV_SEED_FILES: Readonly<Record<string, string>> = {
  "package-lock.json": JSON.stringify({
    name: "cdas-seed", version: "1.0.0", lockfileVersion: 3, requires: true,
    packages: { "": { name: "cdas-seed", version: "1.0.0", dependencies: { lodash: "4.17.21" } }, "node_modules/lodash": { version: "4.17.21" } },
  }),
  "requirements.txt": "requests==2.32.3\n",
  "packages.lock.json": JSON.stringify({ version: 1, dependencies: { "net8.0": { "Newtonsoft.Json": { type: "Direct", requested: "[13.0.3, )", resolved: "13.0.3", contentHash: "x" } } } }),
  "go.mod": "module example.com/dasseed\n\ngo 1.21\n\nrequire golang.org/x/text v0.14.0\n",
  "Cargo.lock": "version = 3\n\n[[package]]\nname = \"smallvec\"\nversion = \"1.13.2\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
  "gradle.lockfile": "com.google.guava:guava:33.0.0-jre=compileClasspath\nempty=\n",
  "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n",
  "composer.lock": JSON.stringify({ packages: [{ name: "guzzlehttp/guzzle", version: "7.9.2" }], "packages-dev": [] }),
};

export interface ScannerDbRecord {
  schema: typeof SCANNER_DB_SCHEMA;
  tool: ScannerDbTool;
  /** Generation directory name under <cacheRoot>/scanner-db/<tool>/. */
  generation: string;
  /** The scanner image whose updater produced the database. */
  image: string;
  /** CDAS clock time the download completed; the 24h age is measured from here. */
  downloaded_at: string;
  /** Hosts the updater is expected to contact (documentation; the update container has general outbound access). */
  source_hosts: string[];
  /** Updater argv as run (an NVD API key is never in argv: it is passed in a scratch property file). */
  argv: string[];
  nvd_api_key_used: boolean;
  exit_code: number;
  /** Timestamps the database itself states (e.g. trivy metadata UpdatedAt), recorded, not trusted for age. */
  upstream: Record<string, string>;
  tree_sha256: string;
  files: number;
  bytes: number;
  /** SHA-256 of the updater's stdout+stderr. */
  log_sha256: string;
  /** Incremental update (dependency-check): tree digest of the verified earlier CDAS download it started from; null for a full download. */
  based_on_tree_sha256: string | null;
  /** SHA-256 of canonicalJson of every field above; a record that fails it is discarded. */
  record_sha256: string;
}

export type ScannerDbStatus = "CURRENT" | "STALE" | "UNAVAILABLE";

export interface ScannerDbResult {
  tool: ScannerDbTool;
  status: ScannerDbStatus;
  /** Always false: scanner databases are downloaded fresh for every review. */
  reused: boolean;
  /** Present only for CURRENT: the read-only mount for the offline scan, bound to the recorded tree digest. */
  mount: SandboxMount | null;
  record: ScannerDbRecord | null;
  reasons: string[];
}

/** One updater run, injectable for tests. */
export interface UpdateRun {
  tool: ScannerDbTool;
  image: string;
  argv: readonly string[];
  env: Readonly<Record<string, string>>;
  dbDir: string;
  scratchDir: string;
  seedDir: string | null;
  timeoutMs: number;
  memoryMb: number;
}
export interface UpdateOutcome { outcome: "EXITED" | "TIMEOUT" | "OUTPUT_LIMIT" | "SPAWN_ERROR"; exit_code: number | null; stdout: string; stderr: string; cleanup_verified: boolean; error: string | null }
export type UpdateRunner = (run: UpdateRun) => Promise<UpdateOutcome>;

interface ScannerUpdateContainerState {
  status?: string;
  exitCode?: number;
  oomKilled?: boolean;
  error?: string;
  startedAt?: string;
  finishedAt?: string;
}

/** Preserve Docker's cause evidence before a failed updater container is removed. */
export function scannerUpdateContainerState(value: string): ScannerUpdateContainerState | null {
  try {
    const raw: unknown = JSON.parse(value);
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
    const state = raw as Record<string, unknown>;
    return {
      ...(typeof state.Status === "string" ? { status: state.Status } : {}),
      ...(typeof state.ExitCode === "number" ? { exitCode: state.ExitCode } : {}),
      ...(typeof state.OOMKilled === "boolean" ? { oomKilled: state.OOMKilled } : {}),
      ...(typeof state.Error === "string" && state.Error !== "" ? { error: state.Error } : {}),
      ...(typeof state.StartedAt === "string" ? { startedAt: state.StartedAt } : {}),
      ...(typeof state.FinishedAt === "string" ? { finishedAt: state.FinishedAt } : {}),
    };
  } catch { return null; }
}

export function scannerUpdateContainerDiagnostic(state: ScannerUpdateContainerState | null, exitCode: number | null): string | null {
  if (state?.oomKilled === true) return "Docker reports OOMKilled=true for the scanner database updater container";
  if (state?.error) return `Docker reports updater container error: ${state.error}`;
  if (exitCode === 137 && state?.oomKilled === false) return "Docker reports OOMKilled=false; exit 137 indicates the updater received SIGKILL from outside its container memory limit, and the external cause is not identified";
  if (state?.exitCode !== undefined && exitCode !== null && state.exitCode !== exitCode) return `Docker container state exit code ${state.exitCode} differs from attached process exit code ${exitCode}`;
  return null;
}

export interface ScannerDbOptions {
  /** Absolute CDAS cache root; databases live under <cacheRoot>/scanner-db/. */
  cacheRoot: string;
  /** The digest-pinned scanner image (the same image that runs the scan). */
  image: string;
  clock: Clock;
  /** Never contact the network. Without cross-review database reuse, scanners requiring a database are unavailable. */
  offline?: boolean;
  /** NVD API key for dependency-check (default: process.env.NVD_API_KEY; empty means none). */
  nvdApiKey?: string | undefined;
  cli?: DockerCli;
  runUpdate?: UpdateRunner;
}

interface ToolSpec {
  hosts: string[];
  argv(propertyFile: string | null): string[];
  env: Record<string, string>;
  seed: boolean;
  okExit: readonly number[];
  timeoutMs: number;
  memoryMb: number;
  /** Problems with a downloaded database, plus timestamps it states. */
  inspect(dbDir: string): { problems: string[]; upstream: Record<string, string> };
}

const NVD_PROPERTY_FILE = "/scratch/cdas-nvd.properties";

const SPECS: Record<ScannerDbTool, ToolSpec> = {
  trivy: {
    hosts: ["mirror.gcr.io", "ghcr.io"],
    argv: () => ["trivy", "image", "--download-db-only", "--cache-dir", "/db", "--no-progress"],
    env: { TMPDIR: "/scratch", HOME: "/scratch" },
    seed: false, okExit: [0], timeoutMs: 20 * 60_000, memoryMb: 2048,
    inspect(dir) {
      const meta = join(dir, "db", "metadata.json");
      if (!existsSync(join(dir, "db", "trivy.db")) || !existsSync(meta)) return { problems: ["trivy database files db/trivy.db and db/metadata.json were not produced"], upstream: {} };
      try {
        const m = readJsonBounded(meta) as { Version?: unknown; UpdatedAt?: unknown; NextUpdate?: unknown };
        if (m.Version !== 2 || typeof m.UpdatedAt !== "string") return { problems: ["trivy db/metadata.json is not a version 2 database description"], upstream: {} };
        return { problems: [], upstream: { trivy_db_updated_at: m.UpdatedAt, ...(typeof m.NextUpdate === "string" ? { trivy_db_next_update: m.NextUpdate } : {}) } };
      } catch (e) { logSwallowed("scanner_db.inspect_failed", e, {}, "INFO");  return { problems: [`trivy db/metadata.json is not JSON: ${(e as Error).message}`], upstream: {} }; }
    },
  },
  "osv-scanner": {
    hosts: ["osv-vulnerabilities.storage.googleapis.com"],
    argv: () => ["osv-scanner", "scan", "--experimental-offline", "--experimental-download-offline-databases", "--format", "json", "-r", "/seed"],
    env: { TMPDIR: "/scratch", HOME: "/scratch", OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: "/db" },
    // 1 = the seed packages have advisories (expected); the database files are what is checked.
    seed: true, okExit: [0, 1], timeoutMs: 20 * 60_000, memoryMb: 4096,
    inspect(dir) {
      const missing = OSV_DB_ECOSYSTEMS.filter((e) => { const z = join(dir, "osv-scanner", e, "all.zip"); return !existsSync(z) || statSync(z).size === 0; });
      return { problems: missing.length ? [`osv-scanner did not download a database for: ${missing.join(", ")}`] : [], upstream: {} };
    },
  },
  "dependency-check": {
    hosts: ["services.nvd.nist.gov", "www.cisa.gov", "raw.githubusercontent.com", "jeremylong.github.io"],
    // NVD drops most 2000-record responses (the default page size); 500-record pages were answered reliably (probe 2026-10-21).
    argv: (propertyFile) => ["dependency-check", "--updateonly", "--data", "/db", "--disableOssIndex", "--nvdApiResultsPerPage", "500", "--nvdMaxRetryCount", "20",
      ...(propertyFile === null ? [] : ["--propertyfile", propertyFile])],
    env: { HOME: "/scratch", JAVA_OPTS: "-Djava.io.tmpdir=/scratch" },
    seed: false, okExit: [0], timeoutMs: 180 * 60_000, memoryMb: 4096,
    inspect(dir) {
      const db = join(dir, "odc.mv.db");
      return { problems: existsSync(db) && statSync(db).size > 0 ? [] : ["dependency-check did not produce its H2 database odc.mv.db"], upstream: {} };
    },
  },
};

export function scannerDbHosts(tool: ScannerDbTool): readonly string[] { return SPECS[tool].hosts; }

const recordHash = (r: Omit<ScannerDbRecord, "record_sha256">): string => sha256Hex(canonicalJson(r));

/** A database tree is a handful of large files (trivy: ~1.6 GB in 2 files); more than this many files is refused. */
const LIMITS: Limits = { ...DEFAULT_LIMITS, maxFiles: 10_000 };

const mountOf = (generationDir: string, r: ScannerDbRecord): SandboxMount => ({ source: join(generationDir, "db"), target: SCANNER_DB_MOUNT, sha256: r.tree_sha256 });

const tail = (t: string): string => t.trim().split(/\r?\n/).slice(-3).join(" | ").slice(0, 600);

/**
 * Download and validate fresh vulnerability data for this review. Never reads an earlier review's database.
 */
export async function prepareScannerDb(tool: ScannerDbTool, opts: ScannerDbOptions): Promise<ScannerDbResult> {
  const dir = join(opts.cacheRoot, "scanner-db", tool);
  const fail = (status: Exclude<ScannerDbStatus, "CURRENT">, reasons: string[], record: ScannerDbRecord | null = null): ScannerDbResult =>
    ({ tool, status, reused: false, mount: null, record, reasons: reasons.map((r) => `${tool} vulnerability database ${status}: ${r}`) });
  if (!isAbsolute(opts.cacheRoot)) return fail("UNAVAILABLE", ["the cache root must be an absolute path"]);
  if (!/@sha256:[0-9a-f]{64}$/.test(opts.image)) return fail("UNAVAILABLE", [`scanner image ${opts.image} is not digest-pinned`]);

  if (opts.offline === true)
    return fail("UNAVAILABLE", ["offline mode: prior-review scanner databases are never reused; no download was attempted"]);

  // The full NVD database (hundreds of thousands of records, hours of downloading) is never fetched: dependency-check has no
  // local database here. NVD is checked per package and CPE by the advisory verifier, using the NVD API key (NVD_API_KEY or nvd.env).
  if (tool === "dependency-check")
    return fail("UNAVAILABLE", ["the full NVD database is deliberately never downloaded; NVD is checked per package by the advisory verifier, and Trivy and OSV cover the dependency lists"]);

  const spec = SPECS[tool];
  const apiKey: string | undefined = undefined; // only dependency-check used the NVD key here, and it is never run
  const generation = `${opts.clock.nowIso().replace(/[:.]/g, "-")}-${process.pid}-${process.hrtime.bigint().toString(36)}`;
  const genDir = join(dir, generation);
  const dbDir = join(genDir, "db");
  const scratchDir = join(genDir, "scratch");
  const seedDir = spec.seed ? join(genDir, "seed") : null;
  const removeTreeVerified = (path: string, event: string): boolean => {
    try {
      rmSync(path, { recursive: true, force: true });
      if (!existsSync(path)) return true;
      defaultLogger.event(event, { path, reason: "path remains after removal" }, "ERROR");
    } catch (e) {
      defaultLogger.event(event, { path, reason: (e as Error).message }, "ERROR");
    }
    return false;
  };
  const discardGeneration = (): boolean => removeTreeVerified(genDir, "runner.scanner_db.generation_cleanup_failed");
  try {
    mkdirSync(dbDir, { recursive: true });
    mkdirSync(scratchDir, { recursive: true });
    if (seedDir !== null) { mkdirSync(seedDir, { recursive: true }); for (const [n, t] of Object.entries(OSV_SEED_FILES)) writeFileSync(join(seedDir, n), t); }
    if (apiKey !== undefined) writeFileSync(join(scratchDir, "cdas-nvd.properties"), `nvd.api.key=${apiKey}\n`, { mode: 0o600 });
  } catch (e) { logSwallowed("scanner_db.fail_failed", e);
    const cleaned = discardGeneration();
    return fail("UNAVAILABLE", [`the database directory could not be prepared: ${(e as Error).message}`, ...(!cleaned ? [`partial database generation remains at ${genDir}; cleanup could not be verified`] : [])]);
  }

  const argv = spec.argv(apiKey === undefined ? null : NVD_PROPERTY_FILE);
  const run = opts.runUpdate ?? dockerUpdateRunner(opts.cli ?? discoverDocker());
  let out: UpdateOutcome;
  let scratchCleanupVerified = false;
  try {
    out = await run({ tool, image: opts.image, argv, env: spec.env, dbDir, scratchDir, seedDir, timeoutMs: spec.timeoutMs, memoryMb: spec.memoryMb });
  } catch (e) {
    logSwallowed("scanner_db.update_runner_failed", e);
    out = { outcome: "SPAWN_ERROR", exit_code: null, stdout: "", stderr: "", cleanup_verified: false, error: (e as Error).message };
  } finally {
    // Scratch never outlives the updater unless removal itself fails; that is surfaced with the exact retained path.
    scratchCleanupVerified = removeTreeVerified(scratchDir, "runner.scanner_db.scratch_cleanup_failed");
  }
  const discard = (): boolean => discardGeneration();
  if (!scratchCleanupVerified) {
    const generationCleanupVerified = discard();
    return fail("UNAVAILABLE", [
      `the updater scratch cleanup was not independently verified at ${scratchDir}`,
      ...(!generationCleanupVerified ? [`partial database generation remains at ${genDir}; cleanup could not be verified`] : [])]);
  }
  if (out.outcome !== "EXITED" || out.exit_code === null || !spec.okExit.includes(out.exit_code)) {
    const generationCleanupVerified = discard();
    const what = out.outcome === "EXITED" ? `the updater exited ${String(out.exit_code)}` : `the updater ${out.outcome}${out.error ? ` (${out.error})` : ""}`;
    const processOutput = tail(out.stderr || out.stdout) || "no output";
    return fail("UNAVAILABLE", [`${what}: ${processOutput}${out.error ? `; diagnostic: ${out.error}` : ""}`,
      ...(!generationCleanupVerified ? [`partial database generation remains at ${genDir}; cleanup could not be verified`] : [])]);
  }
  if (!out.cleanup_verified) { const cleaned = discard(); return fail("UNAVAILABLE", ["the update container's removal could not be verified", ...(!cleaned ? [`partial database generation remains at ${genDir}; cleanup could not be verified`] : [])]); }
  const inspected = spec.inspect(dbDir);
  if (inspected.problems.length) { const cleaned = discard(); return fail("UNAVAILABLE", [...inspected.problems, ...(!cleaned ? [`partial database generation remains at ${genDir}; cleanup could not be verified`] : [])]); }
  const d = treeDigest(dbDir, LIMITS);
  if (!d.ok) { const cleaned = discard(); return fail("UNAVAILABLE", [`the downloaded database cannot be hashed: ${d.reason}`, ...(!cleaned ? [`partial database generation remains at ${genDir}; cleanup could not be verified`] : [])]); }

  const body: Omit<ScannerDbRecord, "record_sha256"> = {
    schema: SCANNER_DB_SCHEMA, tool, generation, image: opts.image, downloaded_at: opts.clock.nowIso(), source_hosts: [...spec.hosts],
    argv: [...argv], nvd_api_key_used: apiKey !== undefined, exit_code: out.exit_code, upstream: inspected.upstream,
    tree_sha256: d.sha256, files: d.files.length, bytes: d.files.reduce((n, f) => n + f.size, 0), log_sha256: sha256Hex(`${out.stdout}\n${out.stderr}`),
    based_on_tree_sha256: null,
  };
  const record: ScannerDbRecord = { ...body, record_sha256: recordHash(body) };
  return { tool, status: "CURRENT", reused: false, mount: mountOf(genDir, record), record, reasons: [] };
}

/**
 * The networked update container. Outbound network (default bridge), but: no reviewed repository, read-only root, non-root,
 * all capabilities dropped, no-new-privileges, memory/pid caps, a hard timeout, and verified removal. Writable: /db and /scratch only.
 */
export function updateContainerArgs(name: string, r: UpdateRun): string[] {
  return ["create", "--name", name, "--label", "cdas.run=scanner-db-update", "--label", `cdas.owner_pid=${process.pid}`, "--pull", "never", "--network", "bridge",
    "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--pids-limit", "256", "--memory", `${r.memoryMb}m`, "--memory-swap", `${r.memoryMb}m`, "--cpus", "2", "--user", "1000:1000",
    "-v", `${r.dbDir}:/db:rw`, "-v", `${r.scratchDir}:/scratch:rw`, ...(r.seedDir === null ? [] : ["-v", `${r.seedDir}:/seed:ro`]),
    ...Object.keys(r.env).sort().flatMap((k) => ["--env", `${k}=${r.env[k]!}`]),
    "--entrypoint", r.argv[0]!, r.image, ...r.argv.slice(1)];
}

/** Confirm the updater sees exactly its declared host binds. Its tmpfs mounts are Docker-managed and are not host binds. */
export function verifyScannerUpdateMounts(mountsJson: string, r: Pick<UpdateRun, "dbDir" | "scratchDir" | "seedDir">): boolean {
  try {
    const parsed: unknown = JSON.parse(mountsJson);
    if (!Array.isArray(parsed)) return false;
    const binds = parsed.filter((m): m is Record<string, unknown> => typeof m === "object" && m !== null && m.Type === "bind");
    const expected = [
      { source: r.dbDir, target: "/db", writable: true },
      { source: r.scratchDir, target: "/scratch", writable: true },
      ...(r.seedDir === null ? [] : [{ source: r.seedDir, target: "/seed", writable: false }]),
    ];
    if (binds.length !== expected.length) return false;
    const norm = (p: string): string => {
      const value = resolve(p).replace(/\\/g, "/");
      return process.platform === "win32" ? value.toLowerCase() : value;
    };
    const seen = new Set<string>();
    for (const actual of binds) {
      if (typeof actual.Destination !== "string" || typeof actual.Source !== "string" || typeof actual.RW !== "boolean" || seen.has(actual.Destination)) return false;
      const wanted = expected.find((m) => m.target === actual.Destination);
      if (!wanted || norm(actual.Source) !== norm(wanted.source) || actual.RW !== wanted.writable) return false;
      seen.add(actual.Destination);
    }
    return expected.every((m) => seen.has(m.target));
  } catch {
    return false;
  }
}

export function dockerUpdateRunner(cli: DockerCli): UpdateRunner {
  return async (r) => {
    const name = `${containerName()}-dbupdate`;
    const made = await dockerExec(cli, updateContainerArgs(name, r), 180_000);
    const inspected = made.ok ? await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .Mounts}}", name], 20_000) : null;
    const mountsMatch = inspected?.ok === true && verifyScannerUpdateMounts(inspected.stdout.trim(), r);
    if (made.ok) defaultLogger.event("runner.scanner_db.mounts_verified", { container: name, tool: r.tool, inspect_ok: inspected?.ok,
      inspect_error: inspected?.stderr.slice(-300) || undefined,
      expected: [{ source: r.dbDir, target: "/db", access: "read-write" }, { source: r.scratchDir, target: "/scratch", access: "read-write" },
        ...(r.seedDir === null ? [] : [{ source: r.seedDir, target: "/seed", access: "read-only" }])],
      verified: mountsMatch, workload_start_authorized: mountsMatch }, mountsMatch ? "INFO" : "ERROR");
    // Keep the stopped container until its final state has been inspected. Removing it in
    // onKill loses OOMKilled, the daemon's error, and the final state exit code.
    const stop = async (): Promise<void> => { await dockerExec(cli, ["kill", name], 15_000); };
    const run = made.ok && mountsMatch
      ? await dockerStream(cli, ["start", "-a", name], r.timeoutMs, 16 * 1024 * 1024, stop)
      : { outcome: "SPAWN_ERROR" as const, exit_code: null, stdout: "", stderr: made.ok ? inspected?.stderr ?? "mount inspection failed" : made.stderr,
        error: !made.ok ? `container could not be created: ${made.stderr.trim().split(/\r?\n/)[0] ?? ""}` : "scanner update mount inspection did not match the declared host binds; workload was never started" };
    const stateInspection = made.ok ? await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .State}}", name], 20_000) : null;
    const containerState = stateInspection?.ok ? scannerUpdateContainerState(stateInspection.stdout.trim()) : null;
    const containerDiagnostic = scannerUpdateContainerDiagnostic(containerState, run.exit_code);
    defaultLogger.event("runner.scanner_db.update_finished", { container: name, tool: r.tool, outcome: run.outcome, attached_exit_code: run.exit_code,
      state_inspect_ok: stateInspection?.ok ?? false, state_inspect_error: stateInspection?.ok === false ? stateInspection.stderr.slice(-300) : undefined,
      state_status: containerState?.status, state_exit_code: containerState?.exitCode, oom_killed: containerState?.oomKilled,
      state_error: containerState?.error, started_at: containerState?.startedAt, finished_at: containerState?.finishedAt, diagnostic: containerDiagnostic },
    containerDiagnostic ? "ERROR" : "INFO");
    const cleanup = await removeVerified(cli, name);
    return { outcome: run.outcome, exit_code: run.exit_code, stdout: run.stdout, stderr: run.stderr, cleanup_verified: cleanup,
      error: run.error ?? containerDiagnostic ?? (made.ok && !stateInspection?.ok ? `could not inspect final updater container state: ${stateInspection?.stderr ?? "no Docker inspect result"}` : null) };
  };
}

/** Offline-scan arguments and environment that point each scanner at its mounted database and forbid any update. */
export function scannerDbScanConfig(tool: ScannerDbTool): { args: string[]; env: Record<string, string> } {
  switch (tool) {
    case "trivy":
      return { args: ["--cache-dir", SCANNER_DB_MOUNT, "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--cache-backend", "memory"], env: {} };
    case "osv-scanner":
      return { args: ["--experimental-offline", "--experimental-all-packages"], env: { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: SCANNER_DB_MOUNT } };
    case "dependency-check":
      return { args: [...DEPENDENCY_CHECK_OFFLINE_ARGS], env: {} };
  }
}

/**
 * dependency-check 10.0.4 analyzers that need the network at scan time. Offline they fail (NodeAudit: exit 14 and "may result in false
 * negatives"), so they are disabled explicitly; npm/yarn/pnpm advisories are covered by osv-scanner and trivy instead.
 */
export const DEPENDENCY_CHECK_OFFLINE_ARGS = ["--noupdate", "--disableOssIndex", "--disableNodeAudit", "--disableYarnAudit", "--disablePnpmAudit", "--disableCentral"] as const;

/**
 * The dependency-check scan command. dependency-check always takes a write lock in its data directory before opening the database
 * (Engine.openDatabase -> WriteLock), and on a read-only mount it retries forever (observed 2026-10-21: a silent hang, no output). So the
 * data directory is a fresh tmpfs directory holding only symlinks to the read-only database files at /opt/cdas-db: the lock file is
 * created on tmpfs, the database itself is never writable. The JSON report goes to stdout; the tool's own log goes to stderr.
 * Exit status is dependency-check's (0 = analysis completed without errors); a missing report exits 91.
 */
export function dependencyCheckScanArgv(targets: readonly string[]): string[] {
  for (const t of targets)
    if (!/^\/work(\/[A-Za-z0-9._@+-]+)*$/.test(t) || t.split("/").some((s) => s === "." || s === ".."))
      throw new Error(`unsafe dependency-check scan target ${JSON.stringify(t)}`);
  const script = [
    `mkdir -p /tmp/dc /tmp/out || exit 90`,
    `for f in ${SCANNER_DB_MOUNT}/*; do ln -s "$f" /tmp/dc/ || exit 90; done`,
    `dependency-check ${targets.map((t) => `--scan '${t}'`).join(" ")} --format JSON --out /tmp/out --data /tmp/dc ${DEPENDENCY_CHECK_OFFLINE_ARGS.join(" ")} >&2`,
    `rc=$?`,
    `[ -f /tmp/out/dependency-check-report.json ] || exit 91`,
    `cat /tmp/out/dependency-check-report.json`,
    `exit $rc`,
  ].join("\n");
  return ["/bin/sh", "-c", script];
}
