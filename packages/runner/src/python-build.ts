import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { guardedCopyFile, guardedMkdir, hashJson, logSwallowed } from "@cdas/core";
import type { DockerCli } from "./docker.js";
import type { AcquiredArtifact, Acquisition } from "./python-acquire.js";
import type { PythonImage } from "./python-images.js";
import { BUILD_BACKEND_SET_PATH } from "./python-build-backends.js";
import { normalizeName, parseWheelName, supportedTags, wheelRank } from "./python-markers.js";
import { DEFAULT_SANDBOX, runInSandbox, type SandboxConfig } from "./sandbox.js";
import { fileSha256, treeDigest } from "./tree-digest.js";

/**
 * Offline sdist builds (pyinstalls.txt "Native and compiled dependencies"; user decision 2026-10-21 "Option 2"). A locked sdist
 * with no compatible wheel is built into a wheel in the approved BUILDER image for the selected runtime, never on the host:
 * - Offline and isolated: the same sandbox as reviewed code (no network, non-root, all capabilities dropped, no-new-privileges,
 *   read-only root, pid/memory/cpu limits, wall-clock timeout, verified removal). The only writable paths are an empty /out and
 *   an empty /scratch; nothing else from the host is mounted writable, and only builder images may have them.
 * - Inputs are only hash-verified bytes: the sdist; the lockfile's wheels (and wheels built earlier in this run); and the
 *   CDAS-pinned build backends (python-build-backends.ts) for projects the lockfile does not lock, since the lockfile's version
 *   always wins. They are mounted read-only at /opt/cdas-build and re-digested immediately before the container is created.
 *   pip runs with --no-index, so a build requirement that is not among them fails the build instead of being fetched. Backend
 *   wheels are build-only: they are never part of the returned install set.
 * - Recorded: source sdist filename and SHA-256, builder image digest, its Python, pip and compiler versions, the exact argv, the
 *   digest of every build input, and the output wheel's filename, SHA-256, size and tag. The output must be exactly one wheel
 *   for the same project and version whose tags the runtime image supports; anything else fails.
 * Any failed build makes the whole set INCONCLUSIVE: no environment is assembled from a partial set.
 */

export const PYTHON_BUILD_SCHEMA = "cdas.python_sdist_build.v1";

/** Where a build input came from: the sdist itself, the repository lockfile, the CDAS-pinned backend set, or an earlier build. */
export type InputOrigin = "sdist" | "lockfile" | "cdas-build-backends" | "built";

export interface BuildRecord {
  name: string;
  version: string;
  source: { filename: string; sha256: string };
  builder: { image: string; python: string; pip: string | null; compiler: string | null };
  /** treeDigest of /opt/cdas-build and its files: everything the build could read besides the builder image. */
  inputs: { sha256: string; files: { filename: string; sha256: string; origin: InputOrigin }[] };
  argv: string[];
  network: "none";
  outcome: "BUILT" | "FAILED";
  output: { filename: string; sha256: string; size: number; tag: string } | null;
  sandbox_config_sha256: string | null;
  reasons: string[];
}

export interface BuildSet {
  schema: typeof PYTHON_BUILD_SCHEMA;
  status: "BUILT" | "NOT_APPLICABLE" | "INCONCLUSIVE";
  builds: BuildRecord[];
  /** Every artifact to install: acquired wheels plus built wheels (kind "wheel", path in the CDAS cache). Empty unless BUILT. */
  wheels: AcquiredArtifact[];
  reasons: string[];
}

export interface BuildOptions {
  cacheRoot: string;
  timeoutMs?: number;
  limits?: Partial<Pick<SandboxConfig, "memory_mb" | "cpus" | "pids" | "tmpfs_mb">>;
  dockerBin?: string;
  cli?: DockerCli;
}

const BUILD_ENV = {
  PATH: "/usr/local/bin:/usr/bin:/bin", HOME: "/scratch", TMPDIR: "/scratch", LANG: "C.UTF-8",
  PIP_NO_INDEX: "1", PIP_NO_CACHE_DIR: "1", PIP_DISABLE_PIP_VERSION_CHECK: "1", PIP_NO_INPUT: "1",
  PYTHONDONTWRITEBYTECODE: "1", SOURCE_DATE_EPOCH: "315532800",
} as const;

const TOOLS_SCRIPT = `import json, subprocess
from importlib import metadata
o = {}
try: o['pip'] = metadata.version('pip')
except Exception as e: o['pip'] = None
try: o['cc'] = subprocess.run(['gcc', '--version'], capture_output=True, text=True, timeout=30).stdout.splitlines()[0]
except Exception as e: o['cc'] = None
print(json.dumps(o))`;

/** pip's own ERROR lines (they name what failed, e.g. a build requirement with no matching input) plus the output's tail. */
const tail = (s: string, n = 6) => {
  const lines = s.trim().split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "");
  const errors = lines.filter((l) => /^ERROR:/.test(l));
  return [...errors, ...lines.slice(-n).filter((l) => !errors.includes(l))].join(" | ");
};

/** Remove an exclusively allocated build scratch directory and verify that it is absent. */
function removeBuildScratch(path: string, purpose: string): string | null {
  try {
    rmSync(path, { recursive: true, force: true });
    if (existsSync(path)) throw new Error("path still exists after removal");
    return null;
  } catch (error) {
    logSwallowed("python_build.scratch_cleanup_failed", error, { path, purpose }, "WARN");
    return `${purpose} scratch cleanup could not be verified at ${path}: ${error instanceof Error ? error.message : String(error)}`;
  }
}

/** `backends` is the acquisition of buildBackendPlan(plan); it is required only when the plan has sdists. */
export async function buildSdists(acq: Acquisition, img: PythonImage, opts: BuildOptions, backends?: Acquisition): Promise<BuildSet> {
  const out = (status: BuildSet["status"], builds: BuildRecord[], wheels: AcquiredArtifact[], reasons: string[]): BuildSet =>
    ({ schema: PYTHON_BUILD_SCHEMA, status, builds, wheels: status === "INCONCLUSIVE" ? [] : wheels, reasons });
  if (acq.status !== "ACQUIRED") return out("INCONCLUSIVE", [], [], [`acquisition is ${acq.status}; nothing is built from an incomplete set`]);
  const sdists = acq.artifacts.filter((a) => a.kind === "sdist");
  const wheels = acq.artifacts.filter((a) => a.kind === "wheel");
  if (sdists.length === 0) return out("NOT_APPLICABLE", [], wheels, []);
  if (backends === undefined || backends.lockfile.path !== BUILD_BACKEND_SET_PATH)
    return out("INCONCLUSIVE", [], [], [`${sdists.length} sdist(s) need building but the CDAS build-backend set was not acquired`]);
  if (backends.status !== "ACQUIRED")
    return out("INCONCLUSIVE", [], [], [`the CDAS build-backend set is ${backends.status}: ${[...backends.needs_network, ...backends.reasons].join("; ")}`]);
  const lockedNames = new Set(acq.artifacts.map((a) => normalizeName(a.name)));
  const buildOnly = backends.artifacts.filter((b) => !lockedNames.has(normalizeName(b.name)));
  const origin = new Map<string, InputOrigin>([...buildOnly.map((b) => [b.sha256, "cdas-build-backends"] as const), ...wheels.map((w) => [w.sha256, "lockfile"] as const)]);

  const config: SandboxConfig = { ...DEFAULT_SANDBOX, memory_mb: 2048, cpus: 2, pids: 512, tmpfs_mb: 256, ...opts.limits, image: img.builder, ...(opts.dockerBin ? { dockerBin: opts.dockerBin } : {}) };
  const root = join(opts.cacheRoot, "python-build");
  mkdirSync(root, { recursive: true });
  const builds: BuildRecord[] = [];
  const reasons: string[] = [];

  // Tool versions, recorded per builder image (an offline sandbox run like the builds themselves).
  const tw = mkdtempSync(join(root, "tools-"));
  const tools = { pip: null as string | null, compiler: null as string | null };
  let probeFailure: string | null = null;
  try {
    mkdirSync(join(tw, "work"));
    const t = await runInSandbox({ config, workspaceDir: join(tw, "work"), workspaceManifestSha256: hashJson([]), argv: ["python3", "-I", "-c", TOOLS_SCRIPT],
      env: BUILD_ENV, timeoutMs: 120_000, maxOutputBytes: 64 * 1024 }, opts.cli);
    if (t.outcome !== "EXITED" || t.exit_code !== 0) probeFailure = `builder ${img.builder} is not usable: ${[...t.reasons, tail(t.stderr)].filter((x) => x).join("; ") || t.outcome}`;
    if (probeFailure === null) {
      try { const o = JSON.parse(t.stdout.trim().split(/\r?\n/).pop() ?? "") as { pip?: unknown; cc?: unknown }; tools.pip = typeof o.pip === "string" ? o.pip : null; tools.compiler = typeof o.cc === "string" ? o.cc : null; }
      catch (e) { logSwallowed("python_build.out_failed", e, {}, "INFO"); probeFailure = `builder ${img.builder} tool probe output is not parseable`; }
      if (probeFailure === null && tools.pip === null) probeFailure = `builder ${img.builder} has no pip`;
    }
  } catch (error) {
    probeFailure = `builder ${img.builder} tool probe failed: ${error instanceof Error ? error.message : String(error)}`;
  }
  const probeCleanupFailure = removeBuildScratch(tw, "builder tool probe");
  if (probeCleanupFailure !== null) return out("INCONCLUSIVE", [], [], [probeFailure, probeCleanupFailure].filter((x): x is string => x !== null));
  if (probeFailure !== null) return out("INCONCLUSIVE", [], [], [probeFailure]);

  const tags = supportedTags(img);
  const available: AcquiredArtifact[] = [...wheels];
  for (const s of sdists) {
    const rec: BuildRecord = {
      name: s.name, version: s.version, source: { filename: s.filename, sha256: s.sha256 },
      builder: { image: img.builder, python: img.python, pip: tools.pip, compiler: tools.compiler },
      inputs: { sha256: "", files: [] }, argv: [], network: "none", outcome: "FAILED", output: null, sandbox_config_sha256: null, reasons: [],
    };
    builds.push(rec);
    const dir = mkdtempSync(join(root, "b-"));
    try {
      const inDir = join(dir, "in"), outDir = join(dir, "out"), scratch = join(dir, "scratch"), work = join(dir, "work");
      for (const d of [inDir, outDir, scratch, work]) mkdirSync(d);
      // Copy only verified bytes in, and verify the copies: the mount digest below then pins exactly these files.
      let copied = true;
      for (const a of [s, ...available, ...buildOnly]) {
        guardedCopyFile("python_build.copy_input", a.path, join(inDir, a.filename));
        if (fileSha256(join(inDir, a.filename)) !== a.sha256) { rec.reasons.push(`HASH_MISMATCH: ${a.filename} does not hash to ${a.sha256} after copying into the build inputs`); copied = false; break; }
      }
      if (!copied) continue;
      const inputs = treeDigest(inDir);
      if (!inputs.ok) { rec.reasons.push(`build inputs: ${inputs.reason}`); continue; }
      rec.inputs = { sha256: inputs.sha256, files: inputs.files.map((f) => ({ filename: f.path, sha256: f.sha256, origin: f.sha256 === s.sha256 ? "sdist" : origin.get(f.sha256) ?? "built" })) };
      rec.argv = ["python3", "-I", "-m", "pip", "wheel", "--no-index", "--find-links", "/opt/cdas-build", "--no-deps", "--no-cache-dir",
        "--disable-pip-version-check", "--no-input", "--progress-bar", "off", "--wheel-dir", "/out", `/opt/cdas-build/${s.filename}`];
      const r = await runInSandbox({ config, workspaceDir: work, workspaceManifestSha256: hashJson([]), argv: rec.argv, env: BUILD_ENV,
        timeoutMs: opts.timeoutMs ?? 15 * 60_000, maxOutputBytes: 4 * 1024 * 1024,
        mounts: [{ source: inDir, target: "/opt/cdas-build", sha256: inputs.sha256 }], writable: { out: outDir, scratch } }, opts.cli);
      rec.sandbox_config_sha256 = r.config_sha256;
      if (r.outcome !== "EXITED" || r.exit_code !== 0) {
        rec.reasons.push(`build of ${s.filename} ${r.outcome === "EXITED" ? `exited ${String(r.exit_code)}` : r.outcome}: ${[...r.reasons, tail(r.stderr) || tail(r.stdout)].filter((x) => x).join("; ")}`);
        continue;
      }
      const produced = treeDigest(outDir);
      if (!produced.ok) { rec.reasons.push(`build output: ${produced.reason}`); continue; }
      if (produced.files.length !== 1 || !produced.files[0]!.path.endsWith(".whl") || produced.files[0]!.path.includes("/")) {
        rec.reasons.push(`build output must be exactly one wheel, found: ${produced.files.map((f) => f.path).join(", ") || "nothing"}`); continue;
      }
      const w = produced.files[0]!;
      const wn = parseWheelName(w.path);
      if (wn === null || normalizeName(wn.name) !== normalizeName(s.name) || wn.version !== s.version) {
        rec.reasons.push(`built wheel '${w.path}' is not ${s.name} ${s.version}`); continue;
      }
      const rank = wheelRank(w.path, tags);
      if (rank === null) { rec.reasons.push(`built wheel '${w.path}' has no tag Python ${img.python} on glibc ${img.glibc.join(".")} supports`); continue; }
      const dest = join(opts.cacheRoot, "python-built", w.sha256);
      rmSync(dest, { recursive: true, force: true });
      guardedMkdir("python_build.dest_mkdir", dest);
      guardedCopyFile("python_build.store_wheel", join(outDir, w.path), join(dest, w.path));
      if (fileSha256(join(dest, w.path)) !== w.sha256) { rec.reasons.push(`HASH_MISMATCH: built wheel changed while being stored`); continue; }
      rec.outcome = "BUILT";
      rec.output = { filename: w.path, sha256: w.sha256, size: w.size, tag: tags[rank]! };
      origin.set(w.sha256, "built");
      available.push({ name: s.name, version: s.version, kind: "wheel", tag: tags[rank]!, filename: w.path, sha256: w.sha256, path: join(dest, w.path), size: w.size, from_cache: false, url_chain: [] });
    } finally {
      const cleanupFailure = removeBuildScratch(dir, `build of ${s.filename}`);
      if (cleanupFailure !== null) {
        rec.outcome = "FAILED";
        rec.output = null;
        rec.reasons.push(cleanupFailure);
      }
    }
  }
  for (const b of builds) if (b.outcome === "FAILED") reasons.push(`${b.name} ${b.version}: ${b.reasons.join("; ") || "build failed"}`);
  return out(reasons.length ? "INCONCLUSIVE" : "BUILT", builds, available, reasons);
}
