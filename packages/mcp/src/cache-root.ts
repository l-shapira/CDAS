import { isAbsolute, join, resolve } from "node:path";
import { resolveTempRoot } from "./runtime-paths.js";

/**
 * The single CDAS cache-root resolver. Explicit cache roots must be absolute; otherwise derive cache from the selected
 * CDAS temp root, whose default is per-user and independent of the process working directory.
 */
export function resolveCacheRoot(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env.CDAS_CACHE_ROOT;
  if (configured !== undefined && configured !== "") {
    if (!isAbsolute(configured) || configured.includes("\0")) throw new Error("CDAS_CACHE_ROOT must be an absolute path without NUL bytes");
    return resolve(configured);
  }
  return join(resolveTempRoot(env), "cache");
}

/** True when CDAS_CACHE_ROOT is set to something that is not an absolute path (so the default was used instead). */
export function cacheRootRejected(env: NodeJS.ProcessEnv = process.env): boolean {
  const configured = env.CDAS_CACHE_ROOT;
  return !!configured && !isAbsolute(configured);
}
