// Builds the CDAS-owned Roslyn syntax helper (tools/cdas-roslyn) into tools/cdas-roslyn/bin.
// Restore uses the committed lock file in locked mode, so the exact package set is reproduced or the build fails.
//
// Fail closed on the cache configuration: the build refuses to start dotnet unless NUGET_PACKAGES and DOTNET_CLI_HOME
// are both set to absolute directories that are not the user-profile defaults and CDAS_CACHE_ROOT (required; this
// workspace: E:\code-review\temp) is set, with both lying beneath it lexically AND physically (symlinks and junctions
// are resolved component by component with lstat, dangling links are refused, so a link cannot redirect a cache outside
// the root nor be followed by mkdir into a not-yet-existing target). Nothing is hardcoded here. The
// NuGet http/plugin/scratch caches are pinned beside DOTNET_CLI_HOME so no fallback location (LOCALAPPDATA) is used.
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readdirSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { restoreStatus } from "./restore-status.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const proj = join(root, "tools", "cdas-roslyn");
const out = join(proj, "bin");
const dll = join(out, "CdasRoslyn.dll");

const refuse = (why) => {
  console.error(`cdas-roslyn: refusing to build: ${why}`);
  process.exit(3);
};
const under = (child, parent) => {
  const r = relative(resolve(parent), resolve(child));
  return r === "" || (!r.startsWith("..") && !isAbsolute(r));
};

// Resolves every symlink/junction component of p with lstat, one component at a time, so a link inside the root
// cannot redirect a cache (including a not-yet-created child) elsewhere. existsSync() is deliberately not used for
// this: it reports false for a DANGLING link, which would let the later recursive mkdirSync() follow the link and
// create the directory at its target. A link whose target does not exist is therefore refused outright.
class LinkError extends Error {}
const resolveLinks = (p, budget = { n: 40 }) => {
  const abs = resolve(p);
  const top = parse(abs).root;
  let cur = top;
  const parts = abs.slice(top.length).split(/[\\/]+/).filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    const next = join(cur, parts[i]);
    let st;
    try {
      st = lstatSync(next);
    } catch (e) {
      if (e && (e.code === "ENOENT" || e.code === "ENOTDIR")) return join(next, ...parts.slice(i + 1)); // genuinely absent: nothing to follow
      throw e;
    }
    if (!st.isSymbolicLink()) {
      cur = next;
      continue;
    }
    if (--budget.n < 0) throw new LinkError(`too many nested links while resolving ${p}`);
    const target = resolveLinks(resolve(cur, readlinkSync(next)), budget);
    try {
      lstatSync(target);
    } catch (e) {
      if (e && (e.code === "ENOENT" || e.code === "ENOTDIR")) throw new LinkError(`'${next}' is a dangling link (its target '${target}' does not exist)`);
      throw e;
    }
    cur = target;
  }
  return cur;
};
// Links are fully resolved first; the longest existing prefix is then canonicalised (case, 8.3 short names).
const physical = (p) => {
  let cur = resolveLinks(p);
  const tail = [];
  while (!existsSync(cur)) {
    const up = dirname(cur);
    if (up === cur) break;
    tail.unshift(cur.slice(up.length).replace(/^[\\/]+/, ""));
    cur = up;
  }
  return join(realpathSync.native(cur), ...tail);
};
const physUnder = (child, parent) => {
  const norm = (s) => (process.platform === "win32" ? s.toLowerCase() : s);
  const r = relative(norm(physical(parent)), norm(physical(child)));
  return r === "" || (!r.startsWith("..") && !isAbsolute(r));
};

// Validated before anything else, including the "up to date" short-circuit: a misconfigured environment is an error
// even when no build would run.
const cacheRoot = process.env.CDAS_CACHE_ROOT;
if (cacheRoot === undefined || cacheRoot.trim() === "") refuse("CDAS_CACHE_ROOT is not set. It is required: set it to the approved cache root (this workspace: E:\\code-review\\temp); both NUGET_PACKAGES and DOTNET_CLI_HOME must lie beneath it");
if (!isAbsolute(cacheRoot)) refuse(`CDAS_CACHE_ROOT must be an absolute path (got '${cacheRoot}')`);
if (!existsSync(cacheRoot) || !statSync(cacheRoot).isDirectory()) refuse(`CDAS_CACHE_ROOT (${cacheRoot}) is not an existing directory`);
const cfg = {};
for (const k of ["NUGET_PACKAGES", "DOTNET_CLI_HOME"]) {
  const v = process.env[k];
  const guard = (f) => {
    try { return f(); } catch (e) { if (e instanceof LinkError) refuse(`${k} (${v}) ${e.message}`); throw e; }
  };
  if (v === undefined || v.trim() === "") refuse(`${k} is not set. Set NUGET_PACKAGES and DOTNET_CLI_HOME to cache directories under CDAS_CACHE_ROOT (${cacheRoot}); no default cache location is used`);
  if (!isAbsolute(v)) refuse(`${k} must be an absolute path (got '${v}')`);
  const home = homedir();
  for (const bad of [join(home, ".nuget"), join(home, ".dotnet")]) if (under(v, bad) || guard(() => physUnder(v, bad))) refuse(`${k} (${v}) is inside the user-profile default cache location ${bad}`);
  if (!under(v, cacheRoot)) refuse(`${k} (${v}) is not under CDAS_CACHE_ROOT (${cacheRoot})`);
  if (!guard(() => physUnder(v, cacheRoot))) refuse(`${k} (${v}) resolves through a link to ${guard(() => physical(v))}, outside CDAS_CACHE_ROOT (${cacheRoot})`);
  if (existsSync(v) && !statSync(v).isDirectory()) refuse(`${k} (${v}) exists and is not a directory`);
  cfg[k] = resolve(v);
}
for (const [k, v] of Object.entries(cfg)) {
  if (!existsSync(v) && !(existsSync(dirname(v)) && statSync(dirname(v)).isDirectory())) refuse(`parent directory of ${k} (${v}) does not exist; create it explicitly`);
}

const newest = (dir) => readdirSync(dir).filter((f) => /\.(cs|csproj|json)$/.test(f))
  .map((f) => statSync(join(dir, f)).mtimeMs).reduce((a, b) => Math.max(a, b), 0);

if (existsSync(dll) && statSync(dll).mtimeMs >= newest(proj) && process.argv[2] !== "--force") {
  console.log("cdas-roslyn: up to date");
  process.exit(0);
}

const intermediate = join(cfg.DOTNET_CLI_HOME, "msbuild-intermediate", "cdas-roslyn");
const restore = restoreStatus(proj, intermediate);
if (restore.complete) console.log(`cdas-roslyn: all ${restore.pinned} pinned packages are already restored on disk; skipping the restore (no download).`);
else console.log(`cdas-roslyn: restore needed: ${restore.why}. The build will restore from NuGet, which needs network access or a populated package cache.`);

const httpCache = join(cfg.DOTNET_CLI_HOME, "nuget-http-cache");
const pluginCache = join(cfg.DOTNET_CLI_HOME, "nuget-plugins-cache");
const scratch = join(cfg.DOTNET_CLI_HOME, "nuget-scratch");
for (const d of [cfg.NUGET_PACKAGES, cfg.DOTNET_CLI_HOME, httpCache, pluginCache, scratch, intermediate]) mkdirSync(d, { recursive: true });
const env = {
  ...process.env,
  NUGET_PACKAGES: cfg.NUGET_PACKAGES, DOTNET_CLI_HOME: cfg.DOTNET_CLI_HOME,
  NUGET_HTTP_CACHE_PATH: httpCache, NUGET_PLUGINS_CACHE_PATH: pluginCache, NUGET_SCRATCH: scratch,
  DOTNET_NOLOGO: "1", DOTNET_CLI_TELEMETRY_OPTOUT: "1",
};
// CORRECTION: the PATH this script inherits may not include the SDK folder even when the image has it (run 5: image PATH had /opt/dotnet,
// the process did not). If the named program is not found and the working folder exists, try the known install folders before failing.
const buildArgs = ["build", proj, "-c", "Release", "-o", out, "-p:BaseIntermediateOutputPath=" + intermediate + "/", "-p:MSBuildProjectExtensionsPath=" + intermediate + "/", "-p:RestoreLockedMode=true", ...(restore.complete ? ["--no-restore"] : []), "--nologo", "-v", "q"];
let dotnet = process.env.CDAS_DOTNET || "dotnet";
let r = spawnSync(dotnet, buildArgs, { stdio: "inherit", env, cwd: proj });
if (r.error && /** @type {NodeJS.ErrnoException} */ (r.error).code === "ENOENT" && existsSync(proj) && !process.env.CDAS_DOTNET) {
  // Ask the operating system first (`where` on Windows, `which` then `whereis` on Linux), then the image's own install folders:
  // CDAS builds the image, so DOTNET_ROOT and /opt/dotnet are known locations, not guesses.
  const ask = (cmd, args) => { const a = spawnSync(cmd, args, { encoding: "utf8", timeout: 10000 }); return a.status === 0 && typeof a.stdout === "string" ? a.stdout : ""; };
  const win = process.platform === "win32";
  const fromWhere = (win ? ask("where", ["dotnet"]) : ask("which", ["dotnet"])).split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const fromWhereis = win ? [] : ask("whereis", ["-b", "dotnet"]).replace(/^dotnet:/, "").trim().split(/\s+/).filter(Boolean);
  const known = [...fromWhere, process.env.DOTNET_ROOT ? `${process.env.DOTNET_ROOT}/dotnet` : null, "/opt/dotnet/dotnet", ...fromWhereis].filter((p) => p !== null && existsSync(p));
  console.error(`cdas-roslyn: looked for dotnet: where/which=${fromWhere.join(",") || "none"}; whereis=${fromWhereis.join(",") || "none"}; DOTNET_ROOT=${process.env.DOTNET_ROOT ?? "(unset)"}; /opt/dotnet/dotnet ${existsSync("/opt/dotnet/dotnet") ? "exists" : "missing"}.`);
  if (known.length > 0) {
    console.error(`cdas-roslyn: '${dotnet}' was not found on PATH; corrected by using ${known[0]}. Set CDAS_DOTNET to silence this.`);
    dotnet = known[0];
    r = spawnSync(dotnet, buildArgs, { stdio: "inherit", env, cwd: proj });
  }
}
if (r.error) {
  // ENOENT is reported for a missing program AND for a missing working folder, so say which of the two it is and what PATH was searched.
  const code = /** @type {NodeJS.ErrnoException} */ (r.error).code;
  console.error(`cdas-roslyn: cannot run '${dotnet}': ${r.error.message}`);
  console.error(`cdas-roslyn: error code ${code ?? "none"}; working folder ${proj} ${existsSync(proj) ? "exists" : "DOES NOT EXIST (that alone causes ENOENT)"}; CDAS_DOTNET=${process.env.CDAS_DOTNET ?? "(unset)"}; PATH=${process.env.PATH ?? "(unset)"}. Install the .NET SDK on PATH, set CDAS_DOTNET to the dotnet host, or make sure tools/cdas-roslyn is present.`);
  process.exit(2);
}
if ((r.status ?? 1) !== 0 && !restore.complete) {
  console.error("cdas-roslyn: the build failed while restoring packages. If this machine has no network, restore the packages once where the network is available (npm run build:roslyn), or point NUGET_PACKAGES at a folder that already holds them, then run this again.");
}
process.exit(r.status ?? 1);
