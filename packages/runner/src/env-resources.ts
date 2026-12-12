import { lstatSync, mkdirSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { canonicalJson, guardedMkdir, guardedRename, guardedWriteFile, hashJson, logSwallowed, readJsonBounded } from "@cdas/core";
import { SANDBOX_CEILINGS } from "./sandbox.js";
import type { EnvRecipeV1 } from "./env-recipe.js";

export const RESOURCE_MEASUREMENT_SCHEMA = "cdas.resource_measurement.v1";
export const RESOURCE_ESTIMATE_SCHEMA = "cdas.resource_estimate.v1";
export const ENV_RESOURCE_POLICY = {
  id: "cdas.env_resource_policy.v1",
  version: 1,
  minimumHistoricalSamples: 3,
  historicalQuantile: 0.95,
  toolchainBaseMb: 512,
  compilerPeakMb: { python: 512, cpp: 1536, dotnet: 1024, node: 768 },
  perJobMb: 512,
  serviceOverheadMb: 256,
  defaultJobs: { python: 1, cpp: 2, dotnet: 2, node: 1 },
  snapshotOverheadMb: 256,
  dependencyOverheadMb: 128,
  outputOverheadMb: 512,
  tmpfsBaseMb: 64,
  temporaryOverheadMb: 512,
  defaultBaselineMs: 30 * 60_000,
  timeoutMultiplier: 2,
  maxResourceRetries: 1,
} as const;

export interface ResourceMeasurement {
  schema: typeof RESOURCE_MEASUREMENT_SCHEMA;
  toolchain_hash: string;
  workload_hash: string;
  measured_at: string;
  peak_memory_mb: number;
  peak_pids: number;
  peak_tmpfs_mb: number;
  elapsed_ms: number;
}
export interface ResourceEstimate {
  schema: typeof RESOURCE_ESTIMATE_SCHEMA;
  policy_id: typeof ENV_RESOURCE_POLICY.id;
  toolchain_hash: string;
  workload_hash: string;
  source: "policy-default" | "historical-measurements";
  historical_samples: number;
  jobs: number;
  limits: { memory_mb: number; cpus: number; pids: number; tmpfs_mb: number; disk_mb: number; timeout_ms: number };
  retry_limit: number;
  estimated: { memory_mb: number; pids: number; tmpfs_mb: number; timeout_ms: number };
  limitations: string[];
}
export interface ResourceEstimateInput {
  recipe: EnvRecipeV1;
  snapshotBytes: number;
  fetchedArtifactBytes: number;
  expectedOutputBytes: number;
  jobs?: number;
  measurements?: readonly ResourceMeasurement[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const finiteNonnegative = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const ceilMb = (bytes: number): number => Math.ceil(bytes / (1024 * 1024));

export function validateResourceMeasurement(value: unknown): value is ResourceMeasurement {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const m = value as Record<string, unknown>;
  const keys = ["schema", "toolchain_hash", "workload_hash", "measured_at", "peak_memory_mb", "peak_pids", "peak_tmpfs_mb", "elapsed_ms"];
  return Object.keys(m).length === keys.length && keys.every((k) => k in m) && m.schema === RESOURCE_MEASUREMENT_SCHEMA &&
    typeof m.toolchain_hash === "string" && HEX64.test(m.toolchain_hash) && typeof m.workload_hash === "string" && HEX64.test(m.workload_hash) &&
    typeof m.measured_at === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(m.measured_at) && Number.isFinite(Date.parse(m.measured_at)) &&
    finiteNonnegative(m.peak_memory_mb) && m.peak_memory_mb > 0 && finiteNonnegative(m.peak_pids) && m.peak_pids > 0 &&
    finiteNonnegative(m.peak_tmpfs_mb) && m.peak_tmpfs_mb > 0 && finiteNonnegative(m.elapsed_ms) && m.elapsed_ms > 0;
}

function quantile(values: number[], q: number): number {
  return [...values].sort((a, b) => a - b)[Math.max(0, Math.ceil(q * values.length) - 1)]!;
}

/** Deterministic Stage 15c resource estimate; it consumes metadata only and never starts a project process. */
export function estimateEnvironmentResources(input: ResourceEstimateInput): ResourceEstimate {
  const { recipe } = input;
  for (const [field, value] of [["snapshotBytes", input.snapshotBytes], ["fetchedArtifactBytes", input.fetchedArtifactBytes], ["expectedOutputBytes", input.expectedOutputBytes]] as const) {
    if (!finiteNonnegative(value)) throw new TypeError(`${field} must be a nonnegative safe integer`);
  }
  const toolchain = recipe.ecosystems.flatMap((e) => e.requirements.map((r) => [e.name, r.component, r.version, r.artifactIds]));
  const toolchain_hash = hashJson({ schema: "cdas.env_toolchain_identity.v1", baseImage: recipe.baseImage, toolchain });
  const workload_hash = hashJson({ schema: "cdas.env_workload_identity.v1", ecosystems: recipe.ecosystems.map((e) => e.name).sort(), snapshotBytes: input.snapshotBytes, artifactBytes: input.fetchedArtifactBytes, outputBytes: input.expectedOutputBytes });
  const jobs = input.jobs ?? Math.min(SANDBOX_CEILINGS.cpus, Math.max(...recipe.ecosystems.map((e) => ENV_RESOURCE_POLICY.defaultJobs[e.name]), 1));
  if (!Number.isSafeInteger(jobs) || jobs < 1 || jobs > SANDBOX_CEILINGS.cpus) throw new TypeError(`jobs must be an integer from 1 to ${SANDBOX_CEILINGS.cpus}`);
  const matching = (input.measurements ?? []).filter((m) => validateResourceMeasurement(m) && m.toolchain_hash === toolchain_hash && m.workload_hash === workload_hash);
  const measured = matching.length >= ENV_RESOURCE_POLICY.minimumHistoricalSamples;
  const estimated = measured ? {
    memory_mb: quantile(matching.map((m) => m.peak_memory_mb), ENV_RESOURCE_POLICY.historicalQuantile),
    pids: quantile(matching.map((m) => m.peak_pids), ENV_RESOURCE_POLICY.historicalQuantile),
    tmpfs_mb: quantile(matching.map((m) => m.peak_tmpfs_mb), ENV_RESOURCE_POLICY.historicalQuantile),
    timeout_ms: quantile(matching.map((m) => m.elapsed_ms), ENV_RESOURCE_POLICY.historicalQuantile) * ENV_RESOURCE_POLICY.timeoutMultiplier,
  } : {
    memory_mb: ENV_RESOURCE_POLICY.toolchainBaseMb + Math.max(...recipe.ecosystems.map((e) => ENV_RESOURCE_POLICY.compilerPeakMb[e.name]), 0) + jobs * ENV_RESOURCE_POLICY.perJobMb + ENV_RESOURCE_POLICY.serviceOverheadMb,
    pids: 64 + jobs * 64,
    tmpfs_mb: Math.max(64, ceilMb(input.expectedOutputBytes) + ENV_RESOURCE_POLICY.tmpfsBaseMb),
    timeout_ms: ENV_RESOURCE_POLICY.defaultBaselineMs * ENV_RESOURCE_POLICY.timeoutMultiplier,
  };
  const disk_mb = ceilMb(input.snapshotBytes) + ceilMb(input.fetchedArtifactBytes) + ceilMb(input.expectedOutputBytes) + ENV_RESOURCE_POLICY.snapshotOverheadMb + ENV_RESOURCE_POLICY.dependencyOverheadMb + ENV_RESOURCE_POLICY.outputOverheadMb + ENV_RESOURCE_POLICY.temporaryOverheadMb;
  const proposed = { memory_mb: estimated.memory_mb, pids: estimated.pids, tmpfs_mb: estimated.tmpfs_mb };
  const limits = { memory_mb: proposed.memory_mb, cpus: Math.min(jobs, SANDBOX_CEILINGS.cpus), pids: proposed.pids, tmpfs_mb: proposed.tmpfs_mb, disk_mb, timeout_ms: estimated.timeout_ms };
  const limitations: string[] = [];
  if (limits.memory_mb > SANDBOX_CEILINGS.memory_mb) limitations.push(`estimated memory ${limits.memory_mb} MiB exceeds central ceiling ${SANDBOX_CEILINGS.memory_mb} MiB`);
  if (limits.pids > SANDBOX_CEILINGS.pids) limitations.push(`estimated PIDs ${limits.pids} exceeds central ceiling ${SANDBOX_CEILINGS.pids}`);
  if (limits.tmpfs_mb > SANDBOX_CEILINGS.tmpfs_mb) limitations.push(`estimated tmpfs ${limits.tmpfs_mb} MiB exceeds central ceiling ${SANDBOX_CEILINGS.tmpfs_mb} MiB`);
  return { schema: RESOURCE_ESTIMATE_SCHEMA, policy_id: ENV_RESOURCE_POLICY.id, toolchain_hash, workload_hash, source: measured ? "historical-measurements" : "policy-default", historical_samples: matching.length, jobs,
    limits, retry_limit: ENV_RESOURCE_POLICY.maxResourceRetries, estimated, limitations };
}

/** Creates a normalized measurement after the caller records sandbox-observed peaks and elapsed time. */
export function createResourceMeasurement(input: Omit<ResourceMeasurement, "schema">): ResourceMeasurement {
  const measurement: ResourceMeasurement = { schema: RESOURCE_MEASUREMENT_SCHEMA, ...input };
  if (!validateResourceMeasurement(measurement)) throw new TypeError("resource measurement is incomplete or invalid");
  return measurement;
}

function measurementsFilePath(cacheRoot: string, toolchainHash: string, workloadHash: string): string {
  if (!isAbsolute(cacheRoot)) throw new TypeError("cacheRoot must be an absolute path");
  if (!HEX64.test(toolchainHash) || !HEX64.test(workloadHash)) throw new TypeError("toolchainHash and workloadHash must be lowercase SHA-256 digests");
  const root = resolve(cacheRoot);
  mkdirSync(root, { recursive: true });
  const rootSt = lstatSync(root);
  if (!rootSt.isDirectory() || rootSt.isSymbolicLink()) throw new Error("cacheRoot must be a real directory");
  const dir = join(root, "measurements");
  mkdirSync(dir, { recursive: true });
  const dirSt = lstatSync(dir);
  if (!dirSt.isDirectory() || dirSt.isSymbolicLink()) throw new Error("measurements directory must be a real directory");
  return join(dir, `${toolchainHash}-${workloadHash}.json`);
}

/** Loads persisted historical resource measurements for `(toolchainHash, workloadHash)` from `CDAS_CACHE_ROOT/measurements/`. */
export function loadResourceMeasurements(cacheRoot: string, toolchainHash: string, workloadHash: string): ResourceMeasurement[] {
  try {
    const file = measurementsFilePath(cacheRoot, toolchainHash, workloadHash);
    const st = lstatSync(file);
    if (!st.isFile() || st.isSymbolicLink()) return [];
    const parsed: unknown = readJsonBounded(file);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is ResourceMeasurement => validateResourceMeasurement(item) && item.toolchain_hash === toolchainHash && item.workload_hash === workloadHash);
  } catch (e) { logSwallowed("env_resources.load_resource_measurements_failed", e, {}, "INFO");
    return [];
  }
}

/** Appends and atomically persists a validated `ResourceMeasurement` under `CDAS_CACHE_ROOT/measurements/`. */
export function recordResourceMeasurement(cacheRoot: string, measurement: ResourceMeasurement): ResourceMeasurement[] {
  if (!validateResourceMeasurement(measurement)) throw new TypeError("resource measurement is incomplete or invalid");
  const file = measurementsFilePath(cacheRoot, measurement.toolchain_hash, measurement.workload_hash);
  const existing = loadResourceMeasurements(cacheRoot, measurement.toolchain_hash, measurement.workload_hash);
  const next = [...existing, measurement].slice(-50);
  const temp = `${file}.${randomUUID()}.part`;
  guardedMkdir("env_resources.mkdir", dirname(file));
  guardedWriteFile("env_resources.write", temp, canonicalJson(next), { encoding: "utf8", flag: "wx" });
  guardedRename("env_resources.rename", temp, file);
  return next;
}
