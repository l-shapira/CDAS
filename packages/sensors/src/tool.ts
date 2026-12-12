import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { DEFAULT_LIMITS, enforceLimit, sha256Hex, type Limits, logSwallowed } from "@cdas/core";
import type { DockerCli, SandboxConfig } from "@cdas/runner";
import type { ReviewMode, SourceBinding } from "@cdas/store";
import { relPath } from "./interpret.js";
import type { SensorRegistry } from "./registry.js";
import type { AccessCheck } from "./scope.js";
import type { SensorManifest, SensorResult } from "./schemas.js";

/** The node runtime that executes JS tools. Bound into `binding.tools` like any other tool. */
export const NODE_TOOL = "node";

export interface ResolvedTool {
  package: string;
  version: string;
  /** Root-relative path of the bin script. */
  bin: string;
  binAbs: string;
  realDir: string;
  package_json_sha256: string;
}

/** Resolve a tool from the reviewed repo's own node_modules only. Returns the reason when it cannot. */
export function resolveTool(root: string, m: SensorManifest, limits: Limits = DEFAULT_LIMITS): ResolvedTool | string {
  const pkgRel = `node_modules/${m.tool.package}`;
  const pkgJson = join(root, pkgRel, "package.json");
  if (!existsSync(pkgJson)) return `missing tool: ${m.tool.package} is not installed in the reviewed repo (${pkgRel}/package.json not found)`;
  enforceLimit(limits, "maxFileBytes", statSync(pkgJson).size, `${pkgRel}/package.json`);
  const bytes = readFileSync(pkgJson);
  let pkg: { version?: unknown; bin?: unknown };
  try {
    pkg = JSON.parse(bytes.toString("utf8")) as typeof pkg;
  } catch (e) { logSwallowed("tool.resolve_tool_failed", e, {}, "INFO");
    return `missing tool: ${pkgRel}/package.json is not valid JSON`;
  }
  if (typeof pkg.version !== "string" || pkg.version.length === 0) return `missing tool: ${pkgRel}/package.json has no version`;
  const binField = typeof pkg.bin === "string" ? pkg.bin : (pkg.bin as Record<string, unknown> | undefined)?.[m.tool.bin];
  if (typeof binField !== "string") return `missing tool: ${m.tool.package} declares no '${m.tool.bin}' bin`;
  const realDir = realpathSync(join(root, pkgRel));
  const binAbs = resolve(join(root, pkgRel), binField);
  const binRel = relPath(resolve(root, pkgRel), binAbs);
  if (binRel === null) return `missing tool: ${m.tool.package} bin '${binField}' escapes its package`;
  if (!existsSync(binAbs)) return `missing tool: ${pkgRel}/${binRel} not found`;
  return { package: m.tool.package, version: pkg.version, bin: `${pkgRel}/${binRel}`, binAbs, realDir, package_json_sha256: sha256Hex(bytes) };
}

/** Tool identities to bind into `SourceBinding.tools` (sorted). Missing tools are simply not listed. */
export function declaredTools(root: string, registry: SensorRegistry): { name: string; version: string }[] {
  const out = new Map<string, string>([[NODE_TOOL, process.version]]);
  for (const id of registry.ids()) {
    if (registry.kind(id) !== "PROCESS") continue;
    const t = resolveTool(root, registry.manifest(id), registry.limits);
    if (typeof t !== "string") out.set(t.package, t.version);
  }
  return [...out.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, version]) => ({ name, version }));
}

export interface SensorContext {
  root: string;
  binding: SourceBinding;
  mode: ReviewMode;
  /** Audited access check (e.g. RunStore.checkAccess). Default: unaudited checkAccess against binding.scope. */
  access?: AccessCheck;
  /**
   * Sandbox backend. When absent, execution is refused (CONTAINMENT_UNAVAILABLE): no repository code runs on the host.
   * Present: tools run inside the verified container sandbox from @cdas/runner.
   */
  sandbox?: SensorSandbox;
  /** Cancellation for IN_PROCESS sensors: an aborted run is NOT_PERFORMED and its partial output is discarded. */
  signal?: AbortSignal;
}

/** Where and how sensors are sandboxed. scratchParent must be absolute and under the CDAS scratch root, never the system temp. */
export interface SensorSandbox {
  config: SandboxConfig;
  scratchParent: string;
  cli?: DockerCli;
  /** Stage 9d (D9): npm cache holding the lockfile-named tarballs; default: npm_config_cache, then the platform npm cache. Read only, never downloaded into. */
  npmCache?: string;
}

export interface SensorRun {
  result: SensorResult;
  /** Raw tool output per invocation, for the evidence directory. */
  outputs: { stdout: string; stderr: string }[];
}

