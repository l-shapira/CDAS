import { logEvent } from "./run-log.js";

/**
 * Task 7: some projects' own build or test scripts refuse to run unless a cache folder is named by environment variables
 * (CDAS's own `npm test` runs `build:roslyn`, which needs CDAS_CACHE_ROOT, NUGET_PACKAGES and DOTNET_CLI_HOME).
 * This reads the project's `build` and `test` script chain, and the script files that chain names, for those variable names.
 * It only reads text. It never runs anything, never reads a secret, and the values it hands back are fixed paths inside the sandbox.
 */

/** The only variable names this detection acts on. Values are fixed, hold no secrets, and are recorded by name in `env_names`. */
export const TOOLCHAIN_ENV_NAMES = ["CDAS_CACHE_ROOT", "NUGET_PACKAGES", "DOTNET_CLI_HOME"] as const;
export const SANDBOX_CACHE_DIR = "/work/.cdas-cache";
export const TOOLCHAIN_ENV_VALUES: Readonly<Record<(typeof TOOLCHAIN_ENV_NAMES)[number], string>> = Object.freeze({
  CDAS_CACHE_ROOT: SANDBOX_CACHE_DIR,
  NUGET_PACKAGES: `${SANDBOX_CACHE_DIR}/nuget`,
  DOTNET_CLI_HOME: `${SANDBOX_CACHE_DIR}/dotnet`,
});
/** Folders (relative to the workspace) the sandbox needs to exist before the scripts start. */
export const TOOLCHAIN_ENV_DIRS: readonly string[] = Object.freeze([".cdas-cache", ".cdas-cache/nuget", ".cdas-cache/dotnet"]);

export const MAX_PACKAGE_JSON_FILES = 50;
export const MAX_SCRIPTS_FOLLOWED = 50;
export const MAX_SCRIPT_FILES_READ = 20;
export const MAX_TEXT_BYTES = 1024 * 1024;
export const MAX_SCRIPT_TEXT = 8192;
const ROOT_SCRIPTS = ["build", "prebuild", "postbuild", "test", "pretest", "posttest"];

export interface ToolchainEnvResult {
  /** Variables to add to the sandbox environment (empty when nothing was found). */
  env: Record<string, string>;
  /** The names of those variables, for the report's `env_names`. Sorted. */
  env_names: string[];
  /** Where each name was found (`package.json scripts.test`, `scripts/build-roslyn.mjs`), for the report. */
  found_in: string[];
  /** Plain notes about anything that was skipped or limited. Never an error. */
  notes: string[];
}

const NAME_RE = new RegExp(`\\b(?:${TOOLCHAIN_ENV_NAMES.join("|")})\\b`);
const FILE_RE = /(?:^|[\s"'=(])((?:\.{1,2}\/)?[A-Za-z0-9_@.\-]+(?:\/[A-Za-z0-9_@.\-]+)*\.(?:mjs|cjs|js|ts|sh|cmd|ps1))(?=$|[\s"')&;|])/g;
const NPM_RUN_RE = /\bnpm\s+(?:--silent\s+|-s\s+)?(?:run(?:-script)?\s+(?:--silent\s+|-s\s+)?([A-Za-z0-9:_.\-]+)|(test|t)\b|(start)\b)/g;

const hasName = (text: string): boolean => NAME_RE.test(text);

/** A script file reference is accepted only if it is a plain relative path inside the project. */
export function safeScriptPath(p: unknown): string | null {
  if (typeof p !== "string" || p.length === 0 || p.length > 260) return null;
  if (p.includes("\0") || p.includes("\\") || p.startsWith("/") || /^[A-Za-z]:/.test(p)) return null;
  const parts = p.replace(/^\.\//, "").split("/");
  if (parts.some((s) => s === ".." || s === "." || s === "")) return null;
  if (parts.includes("node_modules")) return null;
  return parts.join("/");
}

/**
 * @param packageJsonPaths project-relative paths of package.json files to look at (capped at MAX_PACKAGE_JSON_FILES)
 * @param read returns the file's text, or null when it is not available
 */
export function detectToolchainEnv(packageJsonPaths: readonly string[], read: (path: string) => string | null): ToolchainEnvResult {
  const notes: string[] = [];
  const foundIn: string[] = [];
  const fail = (event: string, data: Record<string, unknown>): void => { logEvent(event, data, "WARN"); };

  if (!Array.isArray(packageJsonPaths) || typeof read !== "function") {
    fail("toolchain_env.bad_input", { reason: "packageJsonPaths must be an array and read a function" });
    return { env: {}, env_names: [], found_in: [], notes: ["The project's script check was skipped because CDAS was given invalid input. This is a CDAS fault; nothing was changed."] };
  }
  let pkgPaths = packageJsonPaths.filter((p): p is string => typeof p === "string" && safeScriptPath(p) !== null && p.endsWith("package.json"));
  if (pkgPaths.length > MAX_PACKAGE_JSON_FILES) {
    notes.push(`Only the first ${MAX_PACKAGE_JSON_FILES} of ${pkgPaths.length} package.json files were checked for cache-folder needs.`);
    pkgPaths = pkgPaths.slice(0, MAX_PACKAGE_JSON_FILES);
  }

  let filesRead = 0;
  const readText = (path: string): string | null => {
    let text: string | null;
    try { text = read(path); }
    catch (e) { fail("toolchain_env.read_failed", { path, error: e instanceof Error ? e.message : String(e) }); return null; }
    if (text === null) return null;
    if (typeof text !== "string") { fail("toolchain_env.read_not_text", { path, type: typeof text }); return null; }
    if (Buffer.byteLength(text, "utf8") > MAX_TEXT_BYTES) { notes.push(`${path} is larger than ${MAX_TEXT_BYTES} bytes and was not checked.`); return null; }
    return text;
  };

  const scanned = new Set<string>();
  for (const pkgPath of pkgPaths) {
    const dir = pkgPath.includes("/") ? pkgPath.slice(0, pkgPath.lastIndexOf("/") + 1) : "";
    const raw = readText(pkgPath);
    if (raw === null) continue;
    let scripts: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(raw);
      const s = (parsed as { scripts?: unknown } | null)?.scripts;
      if (s !== undefined && (typeof s !== "object" || s === null || Array.isArray(s))) { notes.push(`${pkgPath}: "scripts" is not an object, so its scripts were not checked.`); continue; }
      scripts = (s ?? {}) as Record<string, unknown>;
    } catch (e) {
      fail("toolchain_env.package_json_unreadable", { path: pkgPath, error: e instanceof Error ? e.message : String(e) });
      notes.push(`${pkgPath} is not valid JSON, so its scripts were not checked (${e instanceof Error ? e.message : "parse error"}).`);
      continue;
    }
    const queue: string[] = ROOT_SCRIPTS.filter((n) => typeof scripts[n] === "string");
    const seen = new Set<string>();
    let followed = 0;
    while (queue.length > 0) {
      const name = queue.shift()!;
      if (seen.has(name)) continue;
      seen.add(name);
      const body = scripts[name];
      if (typeof body !== "string") continue;
      if (++followed > MAX_SCRIPTS_FOLLOWED) { notes.push(`${pkgPath}: more than ${MAX_SCRIPTS_FOLLOWED} chained scripts; the rest were not checked.`); break; }
      if (body.length > MAX_SCRIPT_TEXT) { notes.push(`${pkgPath}: script "${name}" is longer than ${MAX_SCRIPT_TEXT} characters and was not checked.`); continue; }
      if (hasName(body)) foundIn.push(`${pkgPath} scripts.${name}`);
      for (const m of body.matchAll(NPM_RUN_RE)) {
        const next = m[1] ?? (m[2] ? "test" : undefined);
        if (next && typeof scripts[next] === "string" && !seen.has(next)) queue.push(next);
        if (next) for (const pre of [`pre${next}`, `post${next}`]) if (typeof scripts[pre] === "string" && !seen.has(pre)) queue.push(pre);
      }
      for (const m of body.matchAll(FILE_RE)) {
        const rel = safeScriptPath(dir + (m[1] ?? ""));
        if (rel === null || scanned.has(rel)) continue;
        if (filesRead >= MAX_SCRIPT_FILES_READ) { notes.push(`More than ${MAX_SCRIPT_FILES_READ} script files are named by the build and test scripts; the rest were not checked.`); break; }
        scanned.add(rel);
        filesRead += 1;
        const text = readText(rel);
        if (text !== null && hasName(text)) foundIn.push(rel);
      }
    }
  }

  const unique = [...new Set(foundIn)].sort();
  if (unique.length === 0) return { env: {}, env_names: [], found_in: [], notes };
  const env: Record<string, string> = { ...TOOLCHAIN_ENV_VALUES };
  const names = Object.keys(env).sort();
  logEvent("toolchain_env.detected", { found_in: unique, env_names: names });
  notes.push(`The project's own scripts need a cache folder (${unique.join(", ")}), so ${names.join(", ")} were set to fixed folders inside the sandbox (${SANDBOX_CACHE_DIR}).`);
  return { env, env_names: names, found_in: unique, notes };
}
