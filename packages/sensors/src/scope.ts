import { DEFAULT_LIMITS, enforceLimit, type Limits } from "@cdas/core";
import { checkAccess, type ScopeDecision, type ScopeSpec } from "@cdas/store";
import { PATTERN_CHARS } from "./schemas.js";

/**
 * Scope rule for sensor arguments (comparison row 6). Tools expand patterns themselves, which would
 * bypass CDAS's per-path scope check, so every path handed to a tool must be concrete, root-relative,
 * not option-like, and individually ALLOWed. Pattern arguments are refused, never expanded.
 */

/** Audited access check, e.g. `(t, tool) => store.checkAccess(runId, t, tool)`. */
export type AccessCheck = (target: string, tool: string) => ScopeDecision;

export function checkSensorPaths(
  root: string, scope: ScopeSpec, tool: string, paths: readonly string[], limits: Limits = DEFAULT_LIMITS, access?: AccessCheck,
): string[] {
  enforceLimit(limits, "maxFiles", paths.length, `sensor ${tool} path arguments`);
  const check: AccessCheck = access ?? ((t, k) => checkAccess(root, scope, t, k, limits));
  const violations: string[] = [];
  for (const p of paths) {
    const refused =
      p.length === 0 ? "empty path" :
      PATTERN_CHARS.test(p) ? "pattern argument refused (concrete paths only)" :
      p.startsWith("-") ? "option-like path refused" :
      p.includes("\\") || p.startsWith("/") || /^[A-Za-z]:/.test(p) ? "not a root-relative posix path" :
      p.split("/").some((s) => s === ".." || s === "." || s === "") ? "non-normalized path segment" :
      null;
    if (refused !== null) { violations.push(`${JSON.stringify(p)}: ${refused}`); continue; }
    const d = check(p, tool);
    if (d.decision !== "ALLOW") violations.push(`${JSON.stringify(p)}: DENY (${d.rule}: ${d.reason})`);
  }
  return violations;
}
