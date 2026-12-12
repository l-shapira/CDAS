import { lstatSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";

/** Include Windows' user temp even after TEMP/TMP have been redirected. */
export function systemTempRoots(env: NodeJS.ProcessEnv = process.env): string[] {
  return [...new Set([tmpdir(), env.TEMP, env.TMP, env.TMPDIR,
    ...(process.platform === "win32" && env.LOCALAPPDATA ? [join(env.LOCALAPPDATA, "Temp")] : []),
    ...(process.platform === "win32" && env.SystemRoot ? [join(env.SystemRoot, "Temp")] : []),
  ].filter((p): p is string => !!p && isAbsolute(p)).map(p => resolve(p)))];
}

const toolTempName = /^(?:(?:cdas|cdas|build|docker|npm|node|dotnet|vite|vitest|rolldown|rollup)(?:[-_.]|$)|DockerDesktopUpdates$|MSBuildTemp|NuGetScratch)/i;
const isProtectedName = /^(?:(?:.*\.)?reports?|memory|intake|logs)$/i;
const isToolTemp = (name: string): boolean => toolTempName.test(name) && !/(?:^|[-_.])reports?(?:[-_.]|$)/i.test(name) && !isProtectedName.test(name);

/** Cache data only: never Docker's images, virtual disks, credentials or settings. */
export function toolCacheRoots(env: NodeJS.ProcessEnv = process.env): string[] {
  const selectedNpm = env.npm_config_cache ?? env.NPM_CONFIG_CACHE;
  const npmRoots = selectedNpm ? [selectedNpm] : env.LOCALAPPDATA ? [join(env.LOCALAPPDATA, "npm-cache")] : [];
  return [...new Set([
    env.NODE_COMPILE_CACHE,
    ...npmRoots.filter((p): p is string => !!p && isAbsolute(p)).flatMap(p => [join(p, "_cacache"), join(p, "_npx")]),
    ...(env.LOCALAPPDATA ? [join(env.LOCALAPPDATA, "node-gyp", "Cache")] : []),
  ].filter((p): p is string => !!p && isAbsolute(p)).map(p => resolve(p)))];
}

function snapshotTree(path: string, before = new Set<string>()): Set<string> {
  const stat = lstatSync(path);
  before.add(path);
  if (stat.isDirectory() && !stat.isSymbolicLink()) {
    for (const name of readdirSync(path)) snapshotTree(join(path, name), before);
  }
  return before;
}

function cleanTree(path: string, before: ReadonlySet<string>): void {
  try {
    const stat = lstatSync(path);
    if (!before.has(path)) {
      // Never follow junctions, including ones nested in a new directory.
      rmSync(path, { recursive: stat.isDirectory() && !stat.isSymbolicLink(), force: true, maxRetries: 2, retryDelay: 100 });
    } else if (stat.isDirectory() && !stat.isSymbolicLink()) {
      for (const name of readdirSync(path)) cleanTree(join(path, name), before);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") console.warn(`CDAS temp cleanup retained ${path}: ${String(error)}`);
  }
}

/** Remove tool temp/cache entries added during this run, including inside existing folders.
 * Existing files, unrelated temp names and reports are preserved. Concurrent tools can
 * also add files to these shared caches; names and the snapshot cannot prove ownership.
 */
export function beginTestTempCleanup(roots?: string[], cacheRoots = roots ? [] : toolCacheRoots()): () => void {
  const trees = new Map<string, Set<string> | null>();
  const capture = (path: string): void => {
    try { trees.set(path, snapshotTree(path)); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") trees.set(path, new Set());
      else { trees.set(path, null); console.warn(`CDAS temp cleanup could not inspect ${path}: ${String(error)}`); }
    }
  };
  const inspectedRoots = (roots ?? systemTempRoots()).filter(root => {
    try {
      for (const name of readdirSync(root)) if (isToolTemp(name)) capture(join(root, name));
      return true;
    } catch (error) { console.warn(`CDAS temp cleanup could not inspect ${root}: ${String(error)}`); return false; }
  });
  for (const path of cacheRoots) capture(path);
  return () => {
    for (const root of inspectedRoots) {
      try {
        for (const name of readdirSync(root)) {
          if (!isToolTemp(name)) continue;
          const path = join(root, name);
          if (!trees.has(path)) trees.set(path, new Set());
        }
      } catch (error) { console.warn(`CDAS temp cleanup could not inspect ${root}: ${String(error)}`); }
    }
    for (const [path, before] of trees) if (before !== null) cleanTree(path, before);
  };
}
