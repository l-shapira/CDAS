import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { hashJson, logSwallowed, readJsonBounded } from "@cdas/core";
import { createWorkspace, discoverDocker, integrityAllowsExecution, probeSandbox, runInSandbox, verifyDependencyIntegrity, WorkspaceError, type ProbeCheck } from "@cdas/runner";
import { executeSensorWith, type ExecHandle, type ExecStrategy } from "./execute.js";
import type { SensorRegistry } from "./registry.js";
import type { ProcessResult } from "./runner.js";
import { WINDOWS_INHERITED_ENV } from "./runner.js";
import type { SensorResult } from "./schemas.js";
import type { SensorContext, SensorRun } from "./tool.js";

/** Stable reason prefix (same as sensor.ts) so every consumer treats an unavailable sandbox like missing containment. */
const UNAVAILABLE = "CONTAINMENT_UNAVAILABLE";
/** Mount point of the ephemeral workspace inside the container (see @cdas/runner). */
const MOUNT = "/work";

let seq = 0;

/** The image's own Node is the runtime; the host's Node is never used for a sandboxed run. */
const runtimeLabel = (image: string): string => `node ${image.slice(image.indexOf("@") + 1)}`;

interface PackageInfo { realDir: string; json: { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; peerDependencies?: Record<string, string> } }

function readPackage(dir: string): PackageInfo | null {
  const p = join(dir, "package.json");
  if (!existsSync(p)) return null;
  try {
    return { realDir: dir, json: readJsonBounded(p) as PackageInfo["json"] };
  } catch (e) { logSwallowed("sandboxed.read_package_failed", e, {}, "INFO");
    return null;
  }
}

/** Real directory of `name` resolved the way Node would, starting at `from` and ascending. */
function resolvePackage(from: string, name: string): string | null {
  let cur = from;
  for (;;) {
    const cand = join(cur, "node_modules", ...name.split("/"));
    if (existsSync(join(cand, "package.json"))) return realpathSync(cand);
    const up = join(cur, "..");
    if (up === cur) return null;
    cur = up;
  }
}

function isLink(p: string): boolean {
  try {
    return lstatSync(p).isSymbolicLink();
  } catch (e) { logSwallowed("sandboxed.is_link_failed", e, {}, "INFO");
    return false;
  }
}

function topLevelPackages(nm: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(nm).sort()) {
    if (e.startsWith(".")) continue;
    if (e.startsWith("@")) {
      for (const s of readdirSync(join(nm, e)).sort()) if (!s.startsWith(".")) out.push(`${e}/${s}`);
    } else out.push(e);
  }
  return out;
}

/**
 * The packages the tool (and the repo's own configuration imports) can load, laid out flat under `node_modules/`:
 * the tool, every top-level package of the repo's node_modules, and the dependency closure of those, each resolved
 * from its real location (junctions followed once, here, at the boundary). Two different packages wanting the same
 * flat name is refused: the layout could not be reproduced faithfully.
 */
export function nodeModulesClosure(root: string, toolPackage: string | null): { dirs: { from: string; to: string }[] } | string {
  const nm = join(root, "node_modules");
  const chosen = new Map<string, string>(); // flat name -> real dir
  const queue: string[] = [];
  const add = (name: string, real: string): string | null => {
    const prev = chosen.get(name);
    if (prev !== undefined) return prev === real ? null : `dependency layout cannot be reproduced: '${name}' resolves to both ${prev} and ${real}`;
    chosen.set(name, real);
    queue.push(name);
    return null;
  };
  if (toolPackage !== null) {
    const toolReal = resolvePackage(root, toolPackage);
    if (toolReal === null) return `missing tool: ${toolPackage} is not installed in the reviewed repo`;
    const e0 = add(toolPackage, toolReal);
    if (e0) return e0;
  }
  for (const n of existsSync(nm) ? topLevelPackages(nm) : []) {
    const real = resolvePackage(root, n);
    if (real === null) continue;
    const e = add(n, real);
    if (e) return e;
  }
  while (queue.length) {
    const name = queue.shift()!;
    const pkg = readPackage(chosen.get(name)!);
    if (pkg === null) continue;
    const required = { ...(pkg.json.dependencies ?? {}), ...(pkg.json.optionalDependencies ?? {}) };
    for (const dep of Object.keys(required).sort()) {
      if (chosen.has(dep)) continue;
      const real = resolvePackage(pkg.realDir, dep);
      if (real === null) continue; // an absent optional/platform dependency surfaces as a tool error, not here
      const e = add(dep, real);
      if (e) return e;
    }
  }
  return { dirs: [...chosen.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([n, from]) => ({ from, to: `node_modules/${n}` })) };
}

/** Container environment: the bound environment minus host-OS variables (host paths mean nothing in the container). */
export function containerEnv(env: Readonly<Record<string, string>>): Record<string, string> {
  const drop = new Set<string>([...WINDOWS_INHERITED_ENV, "TMPDIR"]);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) if (!drop.has(k.toUpperCase())) out[k] = v;
  out["HOME"] = "/tmp";
  return out;
}

function sandboxStrategy(sb: NonNullable<SensorContext["sandbox"]>): ExecStrategy {
  const cli = sb.cli ?? discoverDocker(sb.config.dockerBin);
  return {
    runtime: runtimeLabel(sb.config.image),
    // The host Node is not used; the image digest (recorded in the result) identifies the runtime.
    unbound(tool, binding) {
      const v = binding.tools.find((t) => t.name === tool.package)?.version;
      return v === tool.version ? [] : [`tool not bound: ${tool.package} ${tool.version} is not recorded in the subject binding (bound: ${v ?? "none"})`];
    },
    envProblems: () => [],
    async open(tool, ctx, m, limits): Promise<ExecHandle | string[]> {
      const probe = await probeSandbox(sb.config, cli);
      if (!probe.available) return [`${UNAVAILABLE}: SANDBOX_UNAVAILABLE: ${probe.reasons.join("; ")}`];
      const closure = nodeModulesClosure(ctx.root, tool.package);
      if (typeof closure === "string") return [closure];
      // Stage 9d (D9): pre-execution dependency integrity gate over everything the tool can load; anything but VERIFIED blocks.
      const gate = verifyDependencyIntegrity({ root: ctx.root, packages: closure.dirs, limits, npmCache: sb.npmCache });
      if (!integrityAllowsExecution(gate.record))
        return [`${UNAVAILABLE}: ${gate.record.status === "MISMATCH" ? "DEPENDENCY_MISMATCH" : "INTEGRITY_BASELINE_UNAVAILABLE"}: dependency integrity is ${gate.record.status}; nothing was executed`, ...gate.record.alerts];
      let ws;
      try {
        mkdirSync(sb.scratchParent, { recursive: true });
        ws = createWorkspace({
          // Links under node_modules (junctions to a shared install) are bound by link text only; their real content
          // arrives through `closure`, resolved once at this boundary. Everything else must match its bound hash.
          root: ctx.root, externalDirs: closure.dirs,
          files: ctx.binding.files.filter((f) => !(f.path.startsWith("node_modules/") && isLink(join(ctx.root, f.path))))
            .map((f) => ({ path: f.path, sha256: f.sha256 })),
          dependencyIntegrity: gate,
          parent: sb.scratchParent, name: `sensor-${process.pid}-${(seq++).toString(36)}-${process.hrtime.bigint().toString(36)}`, limits,
        });
      } catch (e) {
        if (e instanceof WorkspaceError) return [`sandbox workspace could not be built (${e.message})`];
        throw e;
      }
      const workspace = ws;
      const env = containerEnv(ctx.binding.env);
      const checks: ProbeCheck[] = probe.checks;
      let image = sb.config.image;
      let configSha = "";
      let manifest = workspace.manifest_sha256;
      let runs = 0;
      let cleanup = true;
      let closed = false;
      return {
        interpretRoot: MOUNT,
        toolRealDir: `${MOUNT}/node_modules/${tool.package}`,
        async run(args, mf) {
          const r = await runInSandbox({
            config: sb.config, workspaceDir: workspace.dir, workspaceManifestSha256: workspace.manifest_sha256,
            argv: ["node", `${MOUNT}/${tool.bin}`, ...args], env, timeoutMs: mf.timeout_ms, maxOutputBytes: mf.max_output_bytes,
          }, cli);
          if (r.outcome === "SANDBOX_UNAVAILABLE") return { unavailable: [`${UNAVAILABLE}: ${r.reasons.join("; ")}`] };
          runs++;
          image = r.evidence.image;
          configSha = r.config_sha256;
          manifest = r.evidence.workspace_manifest_sha256;
          cleanup &&= r.evidence.cleanup_verified;
          const exec: ProcessResult = {
            outcome: r.outcome === "EXITED" || r.outcome === "TIMEOUT" || r.outcome === "OUTPUT_LIMIT" ? r.outcome : "SPAWN_ERROR",
            exit_code: r.exit_code, signal: null, stdout: r.stdout, stderr: r.stderr,
            error: r.outcome === "SPAWN_ERROR" ? r.reasons.join("; ") : null, containment: null,
          };
          return { exec };
        },
        close() {
          if (!closed) { closed = true; workspace.destroy(); }
          const trust = cleanup ? [] : ["sandbox container removal could not be verified; the result is not admissible"];
          const sandbox: NonNullable<SensorResult["sandbox"]> = {
            backend: "docker", image, config_sha256: configSha === "" ? hashJson(sb.config) : configSha, workspace_manifest_sha256: manifest,
            network: "none", user: sb.config.user,
            limits: { memory_mb: sb.config.memory_mb, cpus: sb.config.cpus, pids: sb.config.pids, tmpfs_mb: sb.config.tmpfs_mb },
            probe: checks, invocations: runs, cleanup_verified: cleanup,
          };
          return { containment: runs > 0 ? "SANDBOX_DOCKER" as const : "NOT_EXECUTED" as const, ...(runs > 0 ? { sandbox } : {}), trust };
        },
      };
    },
  };
}

/**
 * Production execution: runs the sensor's tool inside the verified Docker sandbox of @cdas/runner. Nothing from the
 * reviewed repository executes on the host. When the sandbox cannot be verified the sensor is NOT_PERFORMED with the
 * CONTAINMENT_UNAVAILABLE prefix; there is no host fallback.
 */
export function executeSensorSandboxed(registry: SensorRegistry, sensorId: string, ctx: SensorContext): Promise<SensorRun> {
  if (ctx.sandbox === undefined) throw new Error("executeSensorSandboxed requires ctx.sandbox");
  return executeSensorWith(registry, sensorId, ctx, sandboxStrategy(ctx.sandbox));
}
