import { enforceLimit, sha256Hex, type Limits, logSwallowed } from "@cdas/core";
import { fileHash, snapshotDeps, type SourceBinding } from "@cdas/store";
import { evaluateApplicability } from "./applicability.js";
import { stderrNote } from "./interpret.js";
import type { SensorRegistry } from "./registry.js";
import { resultFactory } from "./result.js";
import type { ProcessResult } from "./runner.js";
import { checkSensorPaths } from "./scope.js";
import type { Invocation, Observation, SensorManifest, SensorResult, SensorStatus } from "./schemas.js";
import { resolveTool, type ResolvedTool, type SensorContext, type SensorRun } from "./tool.js";

/** Windows' command line limit is 32,767 chars; stay well below it. */
const MAX_ARGV_CHARS = 24_000;

function batches(targets: readonly string[], fixed: number): string[][] {
  const out: string[][] = [];
  let cur: string[] = [];
  let len = fixed;
  for (const t of targets) {
    if (t.length + 1 + fixed > MAX_ARGV_CHARS) throw new Error(`sensor argument too long: ${t.slice(0, 80)}…`);
    if (cur.length > 0 && len + t.length + 1 > MAX_ARGV_CHARS) { out.push(cur); cur = []; len = fixed; }
    cur.push(t);
    len += t.length + 1;
  }
  if (cur.length) out.push(cur);
  return out;
}

function diskMismatches(root: string, binding: SourceBinding, paths: readonly string[], limits: Limits): string[] {
  const bound = new Map(binding.files.map((f) => [f.path, f.sha256]));
  const bad: string[] = [];
  for (const p of paths) {
    let now: string;
    try {
      now = fileHash(root, p, limits);
    } catch (e) { logSwallowed("execute.disk_mismatches_failed", e);
      now = "missing";
    }
    if (now !== bound.get(p)) bad.push(p);
  }
  return bad;
}

const isViolation = (o: Observation, failOn: SensorManifest["fail_on"]): boolean =>
  o.severity === "error" || (o.severity === "warning" && failOn === "warning");

const obsKey = (o: Observation): string =>
  `${o.location?.path ?? ""}\0${String(o.location?.line ?? 0).padStart(10, "0")}\0${String(o.location?.column ?? 0).padStart(10, "0")}\0${o.rule}\0${o.severity}\0${o.message}`;

/** One prepared place to run tool invocations (host process or container). Closed exactly once. */
export interface ExecHandle {
  /** Root the adapter relativizes tool output against (the host root, or the sandbox mount point). */
  interpretRoot: string;
  /** Tool package directory as the tool itself sees it. */
  toolRealDir: string;
  run(args: readonly string[], m: SensorManifest): Promise<{ exec: ProcessResult } | { unavailable: string[] }>;
  /** Releases the workspace; returns the record to put on the result. */
  close(): Pick<SensorResult, "containment" | "sandbox"> & { trust: string[] };
}

export interface ExecStrategy {
  /** Runtime identity recorded in `tool.runtime`. */
  runtime: string;
  /** Reasons the tool or runtime is not bound to the subject (NOT_PERFORMED). */
  unbound(tool: ResolvedTool, binding: SourceBinding): string[];
  /** Reasons the environment is not fully bound (NOT_PERFORMED). */
  envProblems(binding: SourceBinding): string[];
  /** Prepare execution, or return the reasons it cannot be done (NOT_PERFORMED). */
  open(tool: ResolvedTool, ctx: SensorContext, m: SensorManifest, limits: Limits): Promise<ExecHandle | string[]>;
}

/**
 * Shared orchestration for every execution backend: scope, binding, freshness, batching, interpretation, status.
 * Never throws for tool problems: every failure mode becomes an explicit non-PASS status with a reason.
 */
export async function executeSensorWith(registry: SensorRegistry, sensorId: string, ctx: SensorContext, strategy: ExecStrategy): Promise<SensorRun> {
  const m = registry.manifest(sensorId);
  const adapter = registry.adapter(sensorId);
  const limits = registry.limits;
  const { root, binding, mode } = ctx;
  const finish = resultFactory(registry, sensorId, ctx);

  const app = evaluateApplicability(m, binding, mode);
  if (app.kind !== "APPLICABLE") return finish(app.kind, app.reasons);
  const { targets, config } = app;
  enforceLimit(limits, "maxFiles", targets.length, `sensor ${sensorId} targets`);

  if (!binding.scope.tools.includes(m.tool.package))
    return finish("NOT_PERFORMED", [`scope violation: tool '${m.tool.package}' is not in the scope tool allowlist`], { targets });
  const violations = checkSensorPaths(root, binding.scope, m.tool.package, [config, ...targets], limits, ctx.access);
  if (violations.length) return finish("NOT_PERFORMED", violations.map((v) => `scope violation: ${v}`), { targets });

  const tool = resolveTool(root, m, limits);
  if (typeof tool === "string") return finish("NOT_PERFORMED", [tool], { targets });
  const toolInfo = { package: tool.package, version: tool.version, bin: tool.bin, package_json_sha256: tool.package_json_sha256, runtime: strategy.runtime };
  const unbound = strategy.unbound(tool, binding);
  if (unbound.length) return finish("NOT_PERFORMED", unbound, { targets, tool: toolInfo });
  const envProblems = strategy.envProblems(binding);
  if (envProblems.length) return finish("NOT_PERFORMED", envProblems, { targets, tool: toolInfo });

  const configuration = { path: config, sha256: binding.files.find((f) => f.path === config)!.sha256 };
  const before = diskMismatches(root, binding, [config, ...targets], limits);
  if (before.length)
    return finish("NOT_PERFORMED", [`working tree differs from the bound subject: ${before.join(", ")}`], { targets, tool: toolInfo, configuration });

  const deps = snapshotDeps(binding, ["subject", "component:tools", "component:env", "component:scope", "component:limits",
    ...[config, ...targets].map((p) => `file:${p}`)]);
  const handle = await strategy.open(tool, ctx, m, limits);
  if (Array.isArray(handle)) return finish("NOT_PERFORMED", handle, { targets, tool: toolInfo, configuration });

  const groups = adapter.batchable ? batches(targets, adapter.args(m, config, []).join(" ").length + tool.bin.length) : [targets];
  const invocations: Invocation[] = [];
  const outputs: SensorRun["outputs"] = [];
  const trust: string[] = [];
  const coverage: string[] = [];
  const observations: Observation[] = [];
  const notes: string[] = [];
  let record: ReturnType<ExecHandle["close"]> | null = null;
  try {
    for (const group of groups) {
      const args = adapter.args(m, config, group);
      const ran = await handle.run(args, m);
      if ("unavailable" in ran) {
        record = handle.close();
        return finish("NOT_PERFORMED", ran.unavailable, { targets, tool: toolInfo, configuration, deps, invocations, containment: "NOT_EXECUTED" }, outputs);
      }
      const exec = ran.exec;
      invocations.push({
        argv: ["node", tool.bin, ...args], timeout_ms: m.timeout_ms, outcome: exec.outcome, exit_code: exec.exit_code, signal: exec.signal,
        stdout_sha256: sha256Hex(exec.stdout), stdout_bytes: Buffer.byteLength(exec.stdout),
        stderr_sha256: sha256Hex(exec.stderr), stderr_bytes: Buffer.byteLength(exec.stderr),
        containment: exec.containment === null ? null : {
          method: exec.containment.method, trigger: exec.containment.trigger,
          descendants: exec.containment.descendants, verified: exec.containment.verified,
        },
      });
      notes.push(...stderrNote(m.tool.package, exec));
      outputs.push({ stdout: exec.stdout, stderr: exec.stderr });
      const r = adapter.interpret(exec, {
        root: handle.interpretRoot, targets: group, boundFiles: new Set(binding.files.map((f) => f.path)),
        toolRealDir: handle.toolRealDir, timeoutMs: m.timeout_ms, failOn: m.fail_on,
      });
      trust.push(...r.trust);
      coverage.push(...r.coverage);
      observations.push(...r.observations);
    }
  } finally {
    record ??= handle.close();
  }
  trust.push(...record.trust);
  const after = diskMismatches(root, binding, [config, ...targets], limits);
  if (after.length) trust.push(`bound files changed while the sensor ran: ${after.join(", ")}`);
  enforceLimit(limits, "maxEvidenceItems", observations.length, `sensor ${sensorId} observations`);
  observations.sort((a, b) => (obsKey(a) < obsKey(b) ? -1 : obsKey(a) > obsKey(b) ? 1 : 0));

  const failing = observations.filter((o) => isViolation(o, m.fail_on)).length;
  const suppressed = observations.filter((o) => o.severity === "suppressed").length;
  const summary = `${targets.length} target(s); ${failing} violation(s) at fail_on=${m.fail_on}; ${suppressed} suppressed`;
  const status: SensorStatus = trust.length ? "INCONCLUSIVE" : failing > 0 ? "FAIL" : coverage.length ? "INCONCLUSIVE" : "PASS";
  return finish(status, [...trust, ...coverage, summary, ...notes],
    { deps, tool: toolInfo, configuration, targets, invocations, observations, containment: record.containment, ...(record.sandbox ? { sandbox: record.sandbox } : {}) }, outputs);
}
