import { homedir } from "node:os";
import { randomBytes } from "node:crypto";
import { accessSync, closeSync, lstatSync, mkdirSync, openSync, realpathSync, statfsSync, unlinkSync, writeSync } from "node:fs";
import { constants } from "node:fs";
import { isAbsolute, join, posix, resolve, win32 } from "node:path";

function pathFor(platform: NodeJS.Platform): typeof posix | typeof win32 {
  return platform === "win32" ? win32 : posix;
}

/** Per-user CDAS paths. These depend on OS user directories, never the process working directory. */
export function userConfigPath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): string {
  const paths = pathFor(platform);
  if (platform === "win32") {
    const roaming = env.APPDATA || (env.USERPROFILE ? paths.join(env.USERPROFILE, "AppData", "Roaming") : paths.join(home, "AppData", "Roaming"));
    return paths.join(roaming, "CDAS", "config.json");
  }
  if (platform === "darwin") return paths.join(home, "Library", "Application Support", "CDAS", "config.json");
  const xdg = env.XDG_CONFIG_HOME;
  return paths.join(xdg && paths.isAbsolute(xdg) ? xdg : paths.join(home, ".config"), "cdas", "config.json");
}

export function userDataRoot(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): string {
  const paths = pathFor(platform);
  if (platform === "win32") {
    const local = env.LOCALAPPDATA || (env.USERPROFILE ? paths.join(env.USERPROFILE, "AppData", "Local") : paths.join(home, "AppData", "Local"));
    return paths.join(local, "CDAS");
  }
  if (platform === "darwin") return paths.join(home, "Library", "Application Support", "CDAS");
  const xdg = env.XDG_DATA_HOME;
  return paths.join(xdg && paths.isAbsolute(xdg) ? xdg : paths.join(home, ".local", "share"), "cdas");
}

export function defaultTempRoot(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform, home: string = homedir()): string {
  return pathFor(platform).join(userDataRoot(env, platform, home), "temp");
}

/** Resolves an explicitly selected temp root or the portable per-user application default. */
export function resolveTempRoot(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform, home: string = homedir()): string {
  const selected = env.CDAS_TEMP_DIR;
  if (selected !== undefined && selected !== "") {
    const paths = pathFor(platform);
    if (!paths.isAbsolute(selected) || selected.includes("\0")) throw new Error("CDAS_TEMP_DIR must be an absolute path without NUL bytes");
    return paths.resolve(selected);
  }
  return pathFor(platform).resolve(defaultTempRoot(env, platform, home));
}

/** Direct host subprocesses and libraries that use Node's temp resolver to the validated CDAS temp root. */
export function applyRuntimeTempEnvironment(env: NodeJS.ProcessEnv, tempRoot: string): void {
  if (!isAbsolute(tempRoot) || tempRoot.includes("\0")) throw new Error("CDAS temporary root must be an absolute path without NUL bytes");
  const resolved = pathFor(process.platform).resolve(tempRoot);
  env.CDAS_TEMP_DIR = resolved;
  env.TEMP = resolved;
  env.TMP = resolved;
  env.TMPDIR = resolved;
  env.NODE_COMPILE_CACHE = pathFor(process.platform).join(resolved, "node-compile-cache");
}

/** Create and verify one CDAS-owned directory without falling back to another location. */
export function ensureRuntimeDirectory(path: string, purpose: string): string {
  if (!isAbsolute(path) || path.includes("\0")) throw new Error(`${purpose} path must be absolute and contain no NUL bytes: '${path}'`);
  const resolved = resolve(path);
  try { mkdirSync(resolved, { recursive: true }); }
  catch (e) { throw new Error(`cannot create ${purpose} directory '${resolved}': ${e instanceof Error ? e.message : String(e)}`); }
  let st;
  try { st = lstatSync(resolved); }
  catch (e) { throw new Error(`cannot inspect ${purpose} directory '${resolved}': ${e instanceof Error ? e.message : String(e)}`); }
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${purpose} path '${resolved}' must be a real directory, not a symlink or file`);
  let fd: number | undefined;
  let probe: string | undefined;
  try {
    accessSync(resolved, constants.R_OK | constants.W_OK);
    probe = join(resolved, `.cdas-write-check-${process.pid}-${randomBytes(8).toString("hex")}`);
    fd = openSync(probe, "wx", 0o600);
    writeSync(fd, "cdas\n");
    closeSync(fd);
    fd = undefined;
    unlinkSync(probe);
    probe = undefined;
    return realpathSync.native(resolved);
  } catch (e) {
    if (fd !== undefined) { try { closeSync(fd); } catch { /* retain the original failure */ } }
    if (probe !== undefined) { try { unlinkSync(probe); } catch { /* remove only this unique probe */ } }
    throw new Error(`the ${purpose} directory '${resolved}' is not readable and writable: ${e instanceof Error ? e.message : String(e)}`);
  }
}

export function ensureRuntimeStorage(paths: { temp: string; cache: string; scratch: string; reports: string; memory: string }): { temp: string; cache: string; scratch: string; reports: string; memory: string } {
  return {
    temp: ensureRuntimeDirectory(paths.temp, "temporary storage"),
    cache: ensureRuntimeDirectory(paths.cache, "cache"),
    scratch: ensureRuntimeDirectory(paths.scratch, "scratch"),
    reports: ensureRuntimeDirectory(paths.reports, "reports"),
    memory: ensureRuntimeDirectory(paths.memory, "memory"),
  };
}

/** Best-effort free-space diagnostics for already-resolved storage paths; this never changes path selection. */
export function runtimeStorageDiagnostics(paths: { temp: string; cache: string; scratch: string; reports: string; memory: string }): {
  paths: typeof paths;
  free_bytes: Record<keyof typeof paths, number | null>;
} {
  const free_bytes = {} as Record<keyof typeof paths, number | null>;
  for (const key of Object.keys(paths) as (keyof typeof paths)[]) {
    try {
      const fs = statfsSync(paths[key]);
      const available = Number(fs.bavail) * Number(fs.bsize);
      free_bytes[key] = Number.isSafeInteger(available) && available >= 0 ? available : null;
    } catch {
      // Space reporting is diagnostic only. Directory validation already failed startup if the path was unusable.
      free_bytes[key] = null;
    }
  }
  return { paths, free_bytes };
}

export type RuntimeStorageContext = ReturnType<typeof runtimeStorageDiagnostics> & {
  config_source: string;
  host_temp_environment: { CDAS_TEMP_DIR: string; TEMP: string; TMP: string; TMPDIR: string };
  container_temp_policy: "bounded-disposable-tmpfs";
  container_temp_path: "/tmp";
};

/** Build the immutable per-process storage record passed into Stage 0 and later review stages. */
export function createRuntimeStorageContext(
  paths: Parameters<typeof runtimeStorageDiagnostics>[0],
  configSource: string,
): RuntimeStorageContext {
  const diagnostics = runtimeStorageDiagnostics(paths);
  return {
    ...diagnostics,
    config_source: configSource,
    host_temp_environment: { CDAS_TEMP_DIR: paths.temp, TEMP: paths.temp, TMP: paths.temp, TMPDIR: paths.temp },
    container_temp_policy: "bounded-disposable-tmpfs",
    container_temp_path: "/tmp",
  };
}

/** Reject any CDAS-owned persisted directory that resolves inside the project being reviewed. */
export function assertRuntimeStorageOutsideReview(paths: Readonly<Partial<RuntimeStorageContext["paths"]>>, reviewRoot: string): void {
  const project = realpathSync.native(reviewRoot);
  for (const [name, path] of Object.entries(paths)) {
    const storage = realpathSync.native(path);
    const rel = pathFor(process.platform).relative(project, storage);
    if (rel === "" || (rel !== ".." && !rel.startsWith(`..${pathFor(process.platform).sep}`) && !pathFor(process.platform).isAbsolute(rel))) {
      throw new Error(`CDAS ${name} path '${storage}' is inside reviewed repository '${project}'; choose storage outside the project`);
    }
  }
}
