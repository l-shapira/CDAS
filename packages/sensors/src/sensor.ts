import { DEFAULT_LIMITS, enforceLimit, hashJson, sha256Hex, type Limits, logSwallowed } from "@cdas/core";
import { evaluateFreshness, writeVerified, type SourceBinding, type VerifiedArtifact } from "@cdas/store";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { evaluateApplicability } from "./applicability.js";
import type { SensorRegistry } from "./registry.js";
import { resultFactory } from "./result.js";
import { executeInProcessSensor } from "./in-process.js";
import { executeSensorSandboxed } from "./sandboxed.js";
import { SensorResultSchema, type SensorManifest, type SensorResult, type SensorStatus } from "./schemas.js";
import type { SensorContext, SensorRun } from "./tool.js";

export * from "./tool.js";

/** Stable, machine-readable reason prefix for execution refused for lack of containment. */
export const CONTAINMENT_UNAVAILABLE = "CONTAINMENT_UNAVAILABLE";

/**
 * Run one sensor against the bound subject (the production entry point).
 *
 * Fails closed (user decision 2026-10-09): every sensor executes code supplied by the reviewed repository (its
 * node_modules tools, and for ESLint its JS config), so it runs only inside the verified sandbox of @cdas/runner
 * (ctx.sandbox, Stage 8a). With no sandbox configured, or one that cannot be verified, an applicable sensor is
 * NOT_PERFORMED with the stable reason prefix CONTAINMENT_UNAVAILABLE and a required one blocks the gate. There is no
 * host fallback; nothing is installed or run on the host.
 */
export async function runSensor(registry: SensorRegistry, sensorId: string, ctx: SensorContext): Promise<SensorRun> {
  // CDAS-owned in-process analyzers execute no reviewed-repo code, so they need no sandbox (and gain no trust from that).
  if (registry.kind(sensorId) === "IN_PROCESS") return executeInProcessSensor(registry, sensorId, ctx);
  const m = registry.manifest(sensorId);
  const finish = resultFactory(registry, sensorId, ctx);
  const app = evaluateApplicability(m, ctx.binding, ctx.mode);
  if (app.kind !== "APPLICABLE") return finish(app.kind, app.reasons);
  // Stage 8a: execution only inside the verified sandbox. Without one configured, nothing runs.
  if (ctx.sandbox !== undefined) return executeSensorSandboxed(registry, sensorId, ctx);
  return finish("NOT_PERFORMED", [containmentRefusal(m, app.config)], { targets: app.targets });
}

export function containmentRefusal(m: SensorManifest, config: string): string {
  return `${CONTAINMENT_UNAVAILABLE}: ${m.tool.package} would execute code from the reviewed repository ` +
    `(node_modules/${m.tool.package}, configuration ${config}); execution is prohibited until the Stage 8 sandbox provides verified containment`;
}

/* ---------- contract item 5: freshness ---------- */

export interface Assessment {
  sensor_id: string;
  required: boolean;
  /** The status this evidence can establish for the *current* subject. */
  status: SensorStatus;
  stale: boolean;
  reasons: string[];
}

/** Evidence bound to another subject, or whose dependencies changed, establishes nothing: NOT_PERFORMED. */
export function assessResult(registry: SensorRegistry, r: SensorResult, current: SourceBinding): Assessment {
  const reasons: string[] = [];
  if (r.subject_hash !== current.subject_hash) reasons.push(`stale: evidence is bound to subject ${r.subject_hash}, current subject is ${current.subject_hash}`);
  if (registry.manifestHash(r.sensor_id) !== r.manifest_sha256) reasons.push("stale: sensor manifest changed since this result was produced");
  let depReasons: string[];
  try {
    depReasons = evaluateFreshness([{ id: r.sensor_id, deps: r.deps }], current).items[0]!.reasons;
  } catch (e) { logSwallowed("sensor.assess_result_failed", e);
    depReasons = [`freshness could not be evaluated: ${(e as Error).message}`];
  }
  reasons.push(...depReasons.map((d) => `stale: ${d}`));
  if (reasons.length) return { sensor_id: r.sensor_id, required: r.required, status: "NOT_PERFORMED", stale: true, reasons };
  return { sensor_id: r.sensor_id, required: r.required, status: r.status, stale: false, reasons: r.reasons };
}

/* ---------- contract item 4: a required check that cannot run blocks a clean review ---------- */

export interface SensorGate {
  /** True only when every registered sensor has fresh evidence and none is blocking or failing. */
  clean: boolean;
  /** For the DETERMINISTIC phase result: INSUFFICIENT ends the run INCOMPLETE (store machine). */
  phase_status: "COMPLETED" | "INSUFFICIENT";
  /** Required sensors that are NOT_PERFORMED / INCONCLUSIVE / stale / missing, and malformed result sets. */
  blockers: string[];
  /** Sensors with status FAIL (required or not): violations to be interpreted into findings. */
  failing: string[];
  /** Optional sensors that could not establish a status. Reported, not blocking. */
  advisory: string[];
  assessments: Assessment[];
}

/** Why a result cannot be admitted, or null. Exported for the MCP/report layers and tests. */
export function inadmissible(r: SensorResult, status: SensorStatus): string | null {
  if (r.containment === "IN_PROCESS") {
    // User decision 2026-10-21: in-process execution is not a sandbox and earns no PASS (fail closed).
    if (r.in_process === undefined) return "IN_PROCESS result carries no in-process execution record";
    if (r.invocations.length || r.tool !== null || r.sandbox !== undefined) return "IN_PROCESS result carries process or sandbox records it cannot have";
    if (status === "PASS") return "produced IN_PROCESS; an in-process sensor can never establish PASS";
    if (r.in_process.outcome !== "COMPLETED" && (status === "FAIL" || r.observations.length > 0))
      return `in-process analyzer outcome ${r.in_process.outcome} cannot carry observations or establish FAIL`;
    return null;
  }
  if (r.in_process !== undefined) return `result has an in-process record but containment ${r.containment}`;
  if (r.containment === "NOT_EXECUTED") return status === "PASS" ? "produced with containment NOT_EXECUTED; only sandboxed execution (Stage 8) can establish PASS" : null;
  if (r.containment !== "SANDBOX_DOCKER") return `produced with containment ${r.containment}; only sandboxed execution (Stage 8) can establish PASS`;
  const s = r.sandbox;
  if (s === undefined) return "SANDBOX_DOCKER result carries no sandbox record";
  if (s.invocations !== r.invocations.length) return `sandbox record covers ${s.invocations} invocation(s) but the result has ${r.invocations.length}`;
  if (!s.cleanup_verified) return "sandbox container removal was not verified";
  const failed = s.probe.filter((c) => !c.ok).map((c) => c.name);
  if (s.probe.length === 0 || failed.length) return `sandbox probe did not verify isolation${failed.length ? ` (${failed.join(", ")})` : ""}`;
  return null;
}

export function sensorGate(registry: SensorRegistry, results: readonly SensorResult[], current: SourceBinding): SensorGate {
  const blockers: string[] = [];
  const failing: string[] = [];
  const advisory: string[] = [];
  const assessments: Assessment[] = [];
  const known = new Set(registry.ids());
  for (const r of results) if (!known.has(r.sensor_id)) blockers.push(`${r.sensor_id}: result for an unregistered sensor`);
  for (const id of registry.ids()) {
    const m = registry.describe(id);
    const mine = results.filter((r) => r.sensor_id === id);
    if (mine.length > 1) { blockers.push(`${id}: ${mine.length} results for one sensor (ambiguous)`); continue; }
    const a: Assessment = mine.length === 1
      ? assessResult(registry, mine[0]!, current)
      : { sensor_id: id, required: m.required, status: "NOT_PERFORMED", stale: false, reasons: ["no result recorded"] };
    assessments.push(a);
    const line = `${id}: ${a.status}${a.stale ? " (stale)" : ""}: ${a.reasons.join("; ")}`;
    // Fail closed: a result is admissible only when nothing ran (NOT_EXECUTED) or everything ran inside a verified
    // sandbox. PASS additionally requires the sandbox record: every probe check ok and container removal verified.
    const r = mine[0];
    if (r !== undefined && !a.stale) {
      const why = inadmissible(r, a.status);
      if (why !== null) blockers.push(`${id}: ${a.status} is inadmissible: ${why}`);
    }
    if (a.status === "FAIL") failing.push(line);
    else if (a.status === "NOT_PERFORMED" || a.status === "INCONCLUSIVE") (m.required ? blockers : advisory).push(line);
  }
  return {
    clean: blockers.length === 0 && failing.length === 0,
    phase_status: blockers.length ? "INSUFFICIENT" : "COMPLETED",
    blockers, failing, advisory, assessments,
  };
}

/* ---------- evidence (contract item 3) ---------- */

/** Write result + raw outputs immutably under `dir`, each read back and hash-verified. */
export function writeSensorEvidence(dir: string, run: SensorRun, limits: Limits = DEFAULT_LIMITS): VerifiedArtifact[] {
  const id = run.result.sensor_id;
  const out: VerifiedArtifact[] = [];
  mkdirSync(dir, { recursive: true });
  run.outputs.forEach((o, i) => {
    for (const [kind, text] of [["stdout", o.stdout], ["stderr", o.stderr]] as const) {
      const path = join(dir, `${id}.${i + 1}.${kind}.txt`);
      enforceLimit(limits, "maxEvidenceFileBytes", Buffer.byteLength(text), `sensor evidence ${path}`);
      writeFileSync(path, text, { encoding: "utf8", flag: "wx" });
      const sha = sha256Hex(readFileSync(path));
      const expected = run.result.invocations[i]![kind === "stdout" ? "stdout_sha256" : "stderr_sha256"];
      if (sha !== expected) throw new Error(`sensor evidence ${path}: read-back hash ${sha} does not match recorded ${expected}`);
      out.push({ path, sha256: sha, verified: true });
    }
  });
  out.push(writeVerified(join(dir, `${id}.result.json`), run.result, SensorResultSchema, {
    immutable: true, crossCheck: (v) => (hashJson(v) === hashJson(run.result) ? null : "result changed on disk"),
  }));
  return out;
}
