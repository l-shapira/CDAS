import { existsSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { canonicalJson, LimitExceededError } from "@cdas/core";
import { sandboxStatus } from "@cdas/sensors";
import { GitSafetyError } from "@cdas/store";
import { resolveCacheRoot } from "./cache-root.js";
import { runLogLogger } from "./run-log.js";

/**
 * `cdas_sandbox_status`: read-only inspection of the repository's `.cdas/sandbox.json` and an independent probe of the
 * container sandbox. It starts only CDAS's own probe container; no repository code runs and nothing is configurable
 * from the call arguments (the policy comes from the bound repository file, validated against CDAS ceilings).
 */
export interface SandboxArgs { root: string; deny?: string[] | undefined }

/**
 * Scratch for sandbox workspaces: CDAS config `scratch_dir`, else `<cache root>/sandbox` (never the system temp, and never inside the
 * reviewed project: scratch under the project made a review of the CDAS repo itself scan its own old workspaces). The cache root is
 * CDAS_CACHE_ROOT (set at startup from the resolved per-user or explicit config).
 */
export function scratchLocation(configured: string | undefined | null, env: NodeJS.ProcessEnv = process.env): string {
  return configured ?? join(resolveCacheRoot(env), "sandbox");
}

export async function sandboxTool(args: SandboxArgs, scratchDir?: string | null): Promise<{ ok: true; text: string } | { ok: false; text: string }> {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  try {
    return { ok: true, text: canonicalJson(await sandboxStatus(args.root, { deny: args.deny ?? [], scratchParent: scratchLocation(scratchDir), logger: runLogLogger })) };
  } catch (e) {
    if (e instanceof GitSafetyError || e instanceof LimitExceededError) return { ok: false, text: e.message };
    throw e;
  }
}
