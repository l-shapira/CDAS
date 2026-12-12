import { existsSync, lstatSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { z } from "zod";
import { BudgetsSchema, type AdversaryBudgets } from "@cdas/adversary";
import { resolveCacheRoot } from "./cache-root.js";
import { SetupSchema, type SetupInput } from "./setup.js";
import { logSwallowed, readJsonBounded, readTextBounded } from "@cdas/core";
import { defaultTempRoot, userConfigPath, userDataRoot } from "./runtime-paths.js";
import type { RuntimeStorageContext } from "./runtime-paths.js";

/**
 * CDAS server configuration. Resolution order: explicit --config, CDAS_CONFIG, platform per-user config, application defaults.
 * The current working directory is never consulted for configuration or storage paths.
 */

export const CONFIG_SCHEMA = "cdas.config.v1";
const PREVIOUS_CONFIG_SCHEMA = "das.config.v1";

export const CdasConfigSchema = z.strictObject({
  schema: z.union([z.literal(CONFIG_SCHEMA), z.literal(PREVIOUS_CONFIG_SCHEMA)]).transform(() => CONFIG_SCHEMA),
  /** Absolute directory for CDAS-owned verified memory. Must lie outside every reviewed repository (checked on every call). */
  memory_dir: z.string().min(1).refine((p) => isAbsolute(p), "memory_dir must be an absolute path"),
  /** Absolute directory for ephemeral sandbox workspaces (Stage 8). Never taken from a reviewed repository. Defaults under the per-user CDAS temp root. */
  scratch_dir: z.string().min(1).refine((p) => isAbsolute(p), "scratch_dir must be an absolute path").optional(),
  /** Directory for CDAS cache root (scanner databases, advisory responses, D6 lock cache). */
  temp_dir: z.string().min(1).refine((p) => isAbsolute(p), "temp_dir must be an absolute path").optional(),
  cache_dir: z.string().min(1).optional(),
  cache_root: z.string().min(1).optional(),
  /** Stage 10.9 first-run options 2 to 5 (dependency source, downloads, image setup, run approval). All optional with safe defaults. */
  setup: SetupSchema.optional(),
  /** Optional adversary time and execution budgets */
  budgets: BudgetsSchema.optional(),
  /** Directory for CDAS text reports (cdas-report-*.txt). Default <root>/cdas/reports. Decision D7. */
  reports_dir: z.unknown().optional(),
});
export type CdasConfig = z.infer<typeof CdasConfigSchema>;

export class ConfigError extends Error {}

export interface LoadedConfig {
  memory_dir: string | null;
  source: string | null;
  scratch_dir?: string | null;
  temp_dir?: string | null;
  temp_dir_configured?: boolean;
  cache_dir?: string | null;
  cache_root?: string | null;
  budgets?: AdversaryBudgets | null;
  reports_dir?: string | null;
  setup?: SetupInput | null;
  /** Resolved once at startup and propagated to Stage 0/review diagnostics; internal, never persisted as config input. */
  runtime_storage?: RuntimeStorageContext;
}
export const NO_CONFIG: LoadedConfig = { memory_dir: null, source: null, scratch_dir: null };

export interface ResolvedReportsDir {
  dir: string;
  defaulted: boolean;
  note?: string;
}

/**
 * Decision D7: resolve reports_dir key from config or default to <root>/cdas/reports.
 * Invalid values fail closed with CONFIG_INVALID_REPORTS_DIR when:
 * empty string, not a string, contains NUL, or relative value that resolves outside <root>.
 * An absolute path is allowed.
 * Location is not hashed into config_sha256 (Decision D2).
 */
export function resolveReportsDir(
  config?: { reports_dir?: unknown } | LoadedConfig | null | undefined,
  root: string = defaultTempRoot(),
): ResolvedReportsDir {
  const reportsDir = (config as { reports_dir?: unknown } | null | undefined)?.reports_dir;
  if (reportsDir !== undefined && reportsDir !== null) {
    if (typeof reportsDir !== "string") {
      throw new ConfigError("CONFIG_INVALID_REPORTS_DIR: reports_dir must be a string");
    }
    if (reportsDir.trim() === "") {
      throw new ConfigError("CONFIG_INVALID_REPORTS_DIR: reports_dir cannot be empty");
    }
    if (reportsDir.includes("\0")) {
      throw new ConfigError("CONFIG_INVALID_REPORTS_DIR: reports_dir cannot contain NUL byte");
    }
    if (isAbsolute(reportsDir)) {
      return { dir: resolve(reportsDir), defaulted: false };
    }
    const absRoot = resolve(root);
    const resolved = resolve(absRoot, reportsDir);
    const rel = relative(absRoot, resolved);
    if (rel.startsWith("..") || isAbsolute(rel)) {
      throw new ConfigError("CONFIG_INVALID_REPORTS_DIR: relative reports_dir resolves outside root");
    }
    return { dir: resolved, defaulted: false };
  }

  // CDAS_REPORTS_DIR (absolute) moves the default; the test suite sets it so test runs never write into the real reports folder.
  const envDir = process.env.CDAS_REPORTS_DIR;
  if (envDir && isAbsolute(envDir)) return { dir: resolve(envDir), defaulted: true, note: "defaulted: reports_dir (CDAS_REPORTS_DIR)" };
  // Default: the CDAS cache folder, never the reviewed project, so a report cannot change the thing it describes.
  const cache = resolveCacheRoot();
  return {
    dir: resolve(cache, "reports"),
    defaulted: true,
    note: "defaulted: reports_dir",
  };
}

export function persistCacheRoot(configPath: string, cacheRoot: string): void {
  if (!isAbsolute(cacheRoot) || cacheRoot.includes("\0")) throw new ConfigError("cache_root must be an absolute path without NUL bytes");
  const resolvedCacheRoot = resolve(cacheRoot);
  let cfg: Record<string, unknown> = {};
  if (existsSync(configPath)) {
    try {
      cfg = readJsonBounded(configPath);
    } catch (e) { logSwallowed("config.persist_cache_root_failed", e, {}, "INFO");
      cfg = {};
    }
  }
  cfg.cache_root = resolvedCacheRoot;
  writeFileSync(configPath, JSON.stringify(cfg, null, 2), "utf8");
}

/** Persist the user's common output root and derive every temporary output directory from it. */
export function persistTempDirectory(configPath: string, tempDir: string): void {
  if (!isAbsolute(tempDir) || tempDir.includes("\0")) throw new ConfigError("temp_dir must be an absolute path without NUL bytes");
  const base = resolve(tempDir);
  mkdirSync(dirname(configPath), { recursive: true });
  mkdirSync(base, { recursive: true });
  const st = lstatSync(base);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new ConfigError("temp_dir must be a real directory, not a symlink or file");
  let cfg: Record<string, unknown> = {};
  if (existsSync(configPath)) cfg = readJsonBounded(configPath) as Record<string, unknown>;
  else cfg = { schema: CONFIG_SCHEMA, memory_dir: resolve(dirname(configPath), "memory") };
  const oldTemp = typeof cfg.temp_dir === "string" && isAbsolute(cfg.temp_dir) ? resolve(cfg.temp_dir) : null;
  const isSeparate = (value: unknown, leaf: string): boolean => {
    if (typeof value !== "string" || value.length === 0) return false;
    if (!oldTemp) return true;
    const path = isAbsolute(value) ? resolve(value) : resolve(dirname(configPath), value);
    return path !== resolve(oldTemp, leaf);
  };
  const storedCache = cfg.cache_root ?? cfg.cache_dir;
  const preserveCache = isSeparate(storedCache, "cache");
  const preserveScratch = isSeparate(cfg.scratch_dir, "workspaces");
  const preserveReports = isSeparate(cfg.reports_dir, "reports");
  cfg.temp_dir = base;
  if (!preserveCache) cfg.cache_dir = resolve(base, "cache");
  if (!preserveScratch) cfg.scratch_dir = resolve(base, "workspaces");
  if (!preserveReports) cfg.reports_dir = resolve(base, "reports");
  writeFileSync(configPath, JSON.stringify(cfg, null, 2), "utf8");
}

export function loadConfig(argv: readonly string[], env: NodeJS.ProcessEnv, read: (p: string) => string = (p) => readTextBounded(p, 1024 * 1024)): LoadedConfig {
  const at = argv.indexOf("--config");
  let path: string | undefined;
  let explicit = false;
  if (at >= 0) {
    path = argv[at + 1];
    if (path === undefined || path.startsWith("--")) throw new ConfigError("--config requires a file path");
    explicit = true;
  } else if (env.CDAS_CONFIG !== undefined && env.CDAS_CONFIG !== "") {
    path = env.CDAS_CONFIG;
    explicit = true;
  } else {
    path = userConfigPath(env);
  }
  if (!isAbsolute(path)) throw new ConfigError(`config path must be absolute, got '${path}'`);
  if (!explicit && !existsSync(path)) {
    const tempDir = env.CDAS_TEMP_DIR !== undefined && env.CDAS_TEMP_DIR !== ""
      ? resolveAbsoluteSetting(env.CDAS_TEMP_DIR, "CDAS_TEMP_DIR")
      : defaultTempRoot(env);
    const memoryDir = join(userDataRoot(env), "memory");
    const cacheDir = env.CDAS_CACHE_ROOT !== undefined && env.CDAS_CACHE_ROOT !== ""
      ? resolveAbsoluteSetting(env.CDAS_CACHE_ROOT, "CDAS_CACHE_ROOT")
      : join(tempDir, "cache");
    return { memory_dir: memoryDir, source: path, temp_dir: tempDir, temp_dir_configured: Boolean(env.CDAS_TEMP_DIR), scratch_dir: join(tempDir, "workspaces"), cache_dir: cacheDir, cache_root: cacheDir, reports_dir: join(tempDir, "reports") };
  }
  let raw: unknown;
  try { raw = JSON.parse(read(path)); } catch (e) { throw new ConfigError(`cannot read config '${path}': ${(e as Error).message}`); }
  const r = CdasConfigSchema.safeParse(raw);
  if (!r.success) throw new ConfigError(`config '${path}' is invalid: ${r.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ")}`);
  if (r.data.temp_dir === undefined && r.data.reports_dir !== undefined && r.data.reports_dir !== null) {
    resolveReportsDir({ reports_dir: r.data.reports_dir }, dirname(path));
  }
  const tempDir = r.data.temp_dir !== undefined
    ? resolve(r.data.temp_dir)
    : env.CDAS_TEMP_DIR !== undefined && env.CDAS_TEMP_DIR !== ""
      ? resolveAbsoluteSetting(env.CDAS_TEMP_DIR, "CDAS_TEMP_DIR")
      : defaultTempRoot(env);
  const rawCache = r.data.cache_root ?? r.data.cache_dir ?? (env.CDAS_CACHE_ROOT ? resolveAbsoluteSetting(env.CDAS_CACHE_ROOT, "CDAS_CACHE_ROOT") : join(tempDir, "cache"));
  const effectiveCache = isAbsolute(rawCache) ? resolve(rawCache) : resolve(dirname(path), rawCache);
  const scratchDir = r.data.scratch_dir !== undefined ? resolve(dirname(path), r.data.scratch_dir) : join(tempDir, "workspaces");
  const reportsDir = r.data.reports_dir !== undefined && r.data.reports_dir !== null
    ? isAbsolute(String(r.data.reports_dir)) ? resolve(String(r.data.reports_dir)) : resolve(dirname(path), String(r.data.reports_dir))
    : join(tempDir, "reports");
  return {
    memory_dir: r.data.memory_dir,
    source: path,
    scratch_dir: scratchDir,
    temp_dir: tempDir,
    temp_dir_configured: r.data.temp_dir !== undefined || Boolean(env.CDAS_TEMP_DIR),
    cache_dir: effectiveCache,
    cache_root: effectiveCache,
    ...(r.data.setup !== undefined ? { setup: r.data.setup } : {}),
    ...(r.data.budgets !== undefined ? { budgets: r.data.budgets as AdversaryBudgets } : {}),
    reports_dir: reportsDir,
  };
}

function resolveAbsoluteSetting(value: string, name: string): string {
  if (!isAbsolute(value) || value.includes("\0")) throw new ConfigError(`${name} must be an absolute path without NUL bytes`);
  return resolve(value);
}
