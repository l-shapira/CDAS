import { existsSync } from "node:fs";
import { isAbsolute } from "node:path";
import { canonicalJson, LimitExceededError } from "@cdas/core";
import { refuseDotnetCommand, type DotnetCommand } from "@cdas/sensors";
import { GitSafetyError } from "@cdas/store";
import { runLogLogger } from "./run-log.js";

/**
 * `cdas_build` / `cdas_test` (Stage 5). The wrappers only ever answer NOT_PERFORMED with CONTAINMENT_UNAVAILABLE: running
 * `dotnet build|test` executes reviewed-repository code, which is prohibited until the Stage 8 sandbox exists. The result
 * is still useful evidence: the bound targets, what would run, the deferred analyzers and the SDK availability.
 */
export interface DotnetArgs { root: string; deny?: string[] | undefined }

export function dotnetTool(command: DotnetCommand, args: DotnetArgs): { ok: true; text: string } | { ok: false; text: string } {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  try {
    return { ok: true, text: canonicalJson(refuseDotnetCommand(args.root, command, { deny: args.deny ?? [] })) };
  } catch (e) {
    if (e instanceof GitSafetyError || e instanceof LimitExceededError) {
      runLogLogger.event("mcp.dotnet.refused", { error: e.message }, "WARN");
      return { ok: false, text: e.message };
    }
    throw e;
  }
}
