import { existsSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { DEFAULT_LIMITS, enforceLimit, type Limits } from "@cdas/core";
import type { ScopeSpec } from "./schemas.js";

/**
 * Deterministic scope enforcement (doc §6): every file/tool access by the server is checked
 * in code and yields ALLOW or DENY with a reason. Deny wins; anything not allowed is denied.
 */

export interface ScopeDecision {
  decision: "ALLOW" | "DENY";
  /** Normalized posix path relative to the review root, or null if it could not be normalized. */
  path: string | null;
  tool: string;
  rule: string;
  reason: string;
}

/** Glob → RegExp. Supports `**`, `*`, `?`; a trailing `/` means "everything below". Case-sensitive. */
export function globToRegExp(glob: string): RegExp {
  const g = glob.endsWith("/") ? `${glob}**` : glob;
  let re = "";
  for (let i = 0; i < g.length; i++) {
    const c = g[i]!;
    if (c === "*") {
      if (g[i + 1] === "*") {
        const slash = g[i + 2] === "/";
        re += slash ? "(?:.*/)?" : ".*";
        i += slash ? 2 : 1;
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`);
}

export function matchesGlob(path: string, glob: string): boolean {
  return globToRegExp(glob).test(path);
}

/** Normalize to a root-relative posix path; null when the target escapes the root (incl. via symlink). */
export function normalizeInRoot(root: string, target: string): string | null {
  const absRoot = resolve(root);
  const abs = resolve(absRoot, target);
  const inside = (r: string, a: string): string | null => {
    const rel = relative(r, a);
    if (rel === "") return "";
    if (rel.startsWith("..") || isAbsolute(rel)) return null;
    return rel.split(sep).join("/");
  };
  const rel = inside(absRoot, abs);
  if (rel === null) return null;
  if (existsSync(abs) && existsSync(absRoot)) {
    // Symlink/junction escape check against the real paths.
    if (inside(realpathSync(absRoot), realpathSync(abs)) === null) return null;
  }
  return rel;
}

export function checkAccess(root: string, spec: ScopeSpec, target: string, tool: string, limits: Limits = DEFAULT_LIMITS): ScopeDecision {
  enforceLimit(limits, "maxPathLength", target.length, "scope check target");
  enforceLimit(limits, "maxStringLength", tool.length, "scope check tool");
  if (!spec.tools.includes(tool))
    return { decision: "DENY", path: null, tool, rule: "tools", reason: `tool '${tool}' not in scope tool allowlist` };
  const path = normalizeInRoot(root, target);
  if (path === null) return { decision: "DENY", path, tool, rule: "root", reason: "path escapes the review root" };
  const deny = spec.deny.find((g) => matchesGlob(path, g));
  if (deny !== undefined) return { decision: "DENY", path, tool, rule: `deny:${deny}`, reason: "matched deny pattern" };
  const allow = spec.allow.find((g) => matchesGlob(path, g));
  if (allow === undefined) return { decision: "DENY", path, tool, rule: "default", reason: "no allow pattern matched" };
  return { decision: "ALLOW", path, tool, rule: `allow:${allow}`, reason: "matched allow pattern" };
}

/** Path-only filter used when building the bound file manifest. */
export function inScope(spec: ScopeSpec, path: string): boolean {
  return !spec.deny.some((g) => matchesGlob(path, g)) && spec.allow.some((g) => matchesGlob(path, g));
}
