import { closeSync, lstatSync, openSync, readFileSync, readSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { enforceLimit, isCodebaseFile, sha256Hex, type Limits, logSwallowed } from "@cdas/core";
import { bindingHash, matchesGlob, snapshotDeps, type ReviewMode, type SourceBinding } from "@cdas/store";
import type { BoundRead, InProcessAnalysis, SensorRegistry } from "./registry.js";
import { resultFactory } from "./result.js";
import type { InProcessSensorManifest, Observation, SensorResult, SensorStatus } from "./schemas.js";
import type { SensorContext, SensorRun } from "./tool.js";

/**
 * IN_PROCESS sensor execution (pyinstalls.txt §1, user decisions 2026-10-21). A CDAS-owned analyzer is called directly:
 * no subprocess, and no fabricated command, PID, exit code or transcript. Every input is read through a reader that
 * refuses content differing from the bound subject. Failures never become PASS, and an IN_PROCESS result is never
 * admissible as PASS at the gate (`inadmissible`).
 */

const HEAD_BYTES = 256;
const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const safeRel = (p: string): boolean => p.length > 0 && !isAbsolute(p) && !p.includes("\\") && !p.split("/").includes("..");

/** First bytes of a regular file under root; symlinks and anything that is not a regular file are never followed. */
export function boundHeadReader(root: string): (path: string) => string | null {
  return (path) => {
    if (!safeRel(path)) return null;
    try {
      const abs = join(root, path);
      if (!lstatSync(abs).isFile()) return null;
      const fd = openSync(abs, "r");
      try {
        const buf = Buffer.alloc(HEAD_BYTES);
        return buf.subarray(0, readSync(fd, buf, 0, HEAD_BYTES, 0)).toString("utf8");
      } finally { closeSync(fd); }
    } catch (e) { logSwallowed("in_process.bound_head_reader_failed", e, {}, "INFO"); return null; }
  };
}

/** Reads bound files only, as regular files, and refuses bytes whose sha256 differs from the bound subject. */
export function boundReader(root: string, binding: SourceBinding, limits: Limits, onRead: (path: string, sha256: string) => void): (path: string) => BoundRead {
  const bound = new Map(binding.files.map((f) => [f.path, f.sha256]));
  return (path) => {
    const expected = bound.get(path);
    if (expected === undefined || !safeRel(path)) return { ok: false, reason: `${path} is not a file of the bound subject` };
    let bytes: Buffer;
    try {
      const abs = join(root, path);
      const st = lstatSync(abs);
      if (!st.isFile()) return { ok: false, reason: `${path} is not a regular file (symlinks are never followed)` };
      if (isCodebaseFile(path) && st.size > limits.maxFileBytes) return { ok: false, reason: `${path} is ${st.size} bytes, over the maxFileBytes limit ${limits.maxFileBytes}` };
      bytes = readFileSync(abs);
    } catch (e) { logSwallowed("in_process.bound_reader_failed", e, {}, "INFO");
      return { ok: false, reason: `${path} could not be read: ${(e as Error).message}` };
    }
    const sha256 = sha256Hex(bytes);
    if (sha256 !== expected) return { ok: false, reason: `stale input: ${path} differs from the bound subject (bound ${expected}, read ${sha256})` };
    onRead(path, sha256);
    return { ok: true, text: bytes.toString("utf8"), sha256 };
  };
}

export type InProcessApplicability =
  | { kind: "NOT_APPLICABLE"; reasons: string[] }
  | { kind: "NOT_PERFORMED"; reasons: string[] }
  | { kind: "APPLICABLE"; candidates: string[]; targets: string[] };

/** Applicability from the bound subject, the mode and file heads (the analyzer's own unit selection). */
export function evaluateInProcessApplicability(registry: SensorRegistry, sensorId: string, binding: SourceBinding, mode: ReviewMode, readHead: (path: string) => string | null): InProcessApplicability {
  const { manifest: m, analyzer } = registry.inProcess(sensorId);
  const candidates = candidatesOf(m, binding);
  const targets = analyzer.select(candidates, readHead).sort(byCodeUnit);
  if (targets.length === 0)
    return { kind: "NOT_APPLICABLE", reasons: [`analyzer ${analyzer.analyzer_id} selected no unit from ${candidates.length} candidate(s) matching include [${m.applies_to.include.join(", ")}] minus exclude [${m.applies_to.exclude.join(", ")}]`] };
  if (!m.allowed_modes.includes(mode))
    return { kind: "NOT_PERFORMED", reasons: [`review mode ${mode} is not allowed for ${m.sensor_id}; allowed: ${m.allowed_modes.join(", ")}`] };
  return { kind: "APPLICABLE", candidates, targets };
}

function candidatesOf(m: InProcessSensorManifest, binding: SourceBinding): string[] {
  const { include, exclude } = m.applies_to;
  return binding.files.map((f) => f.path)
    .filter((p) => include.some((g) => matchesGlob(p, g)) && !exclude.some((g) => matchesGlob(p, g)))
    .sort(byCodeUnit);
}

const isViolation = (o: Observation, failOn: InProcessSensorManifest["fail_on"]): boolean =>
  o.severity === "error" || (o.severity === "warning" && failOn === "warning");

const obsKey = (o: Observation): string =>
  `${o.location?.path ?? ""}\0${String(o.location?.line ?? 0).padStart(10, "0")}\0${String(o.location?.column ?? 0).padStart(10, "0")}\0${o.rule}\0${o.severity}\0${o.message}`;

const sortedRecord = (r: Record<string, string>): Record<string, string> =>
  Object.fromEntries(Object.entries(r).sort(([a], [b]) => byCodeUnit(a, b)));

/** Runs one IN_PROCESS sensor. Never throws for analyzer problems: each becomes an explicit non-PASS status with a reason. */
export async function executeInProcessSensor(registry: SensorRegistry, sensorId: string, ctx: SensorContext): Promise<SensorRun> {
  const { manifest: m, analyzer } = registry.inProcess(sensorId);
  const { root, binding, mode } = ctx;
  const finish = resultFactory(registry, sensorId, ctx);
  const app = evaluateInProcessApplicability(registry, sensorId, binding, mode, boundHeadReader(root));
  if (app.kind !== "APPLICABLE") return finish(app.kind, app.reasons);
  enforceLimit(registry.limits, "maxFiles", app.candidates.length, `sensor ${sensorId} candidates`);

  const inputs = new Map<string, string>();
  const read = boundReader(root, binding, registry.limits, (p, sha) => inputs.set(p, sha));
  const record = (outcome: NonNullable<SensorResult["in_process"]>["outcome"], identity: Record<string, string>) => ({
    analyzer_id: analyzer.analyzer_id, analyzer_version: analyzer.version, identity: sortedRecord(identity), outcome,
    inputs: [...inputs.entries()].sort(([a], [b]) => byCodeUnit(a, b)).map(([path, sha256]) => ({ path, sha256 })),
  });
  const base = { containment: "IN_PROCESS" as const, targets: app.targets };
  const signal = ctx.signal ?? new AbortController().signal;
  if (signal.aborted) return finish("NOT_PERFORMED", [`cancelled before ${analyzer.analyzer_id} started`], { ...base, in_process: record("CANCELLED", {}) });

  let analysis: InProcessAnalysis;
  try {
    analysis = await analyzer.analyze({
      candidates: app.candidates, subject_hash: binding.subject_hash, binding_hash: bindingHash(binding), read, signal, limits: registry.limits,
    });
  } catch (e) { logSwallowed("in_process.record_failed", e);
    // A throwing analyzer establishes nothing: no observation from it is kept.
    return finish("INCONCLUSIVE", [`analyzer ${analyzer.analyzer_id}@${analyzer.version} threw: ${(e as Error)?.message ?? String(e)}`], { ...base, in_process: record("THREW", {}) });
  }
  const deps = snapshotDeps(binding, ["subject", "component:scope", ...[...inputs.keys()].sort(byCodeUnit).map((p) => `file:${p}`)]);
  if (signal.aborted)
    return finish("NOT_PERFORMED", [`cancelled while ${analyzer.analyzer_id} ran; partial output discarded`], { ...base, deps, in_process: record("CANCELLED", analysis.kind === "NOT_APPLICABLE" ? {} : analysis.identity) });
  if (analysis.kind === "NOT_APPLICABLE") return finish("NOT_APPLICABLE", analysis.reasons, { ...base, deps, in_process: record("COMPLETED", {}) });
  if (analysis.kind === "NOT_PERFORMED") return finish("NOT_PERFORMED", analysis.reasons, { ...base, deps, in_process: record("COMPLETED", analysis.identity) });

  const trust = [...analysis.trust];
  // Inputs re-read after analysis: a file changed mid-run makes the whole output unreliable.
  const changed = [...inputs.entries()].filter(([p, sha]) => {
    try { return sha256Hex(readFileSync(join(root, p))) !== sha; } catch (e) { logSwallowed("in_process.record_failed", e); return true; }
  }).map(([p]) => p);
  if (changed.length) trust.push(`bound files changed while the sensor ran: ${changed.join(", ")}`);
  const unknownRule = analysis.observations.filter((o) => o.provenance === undefined || !m.rule_ids.includes(o.provenance.cdas_rule_id));
  if (unknownRule.length) trust.push(`${unknownRule.length} observation(s) lack provenance or name a rule outside ${m.sensor_id}'s rule_ids`);
  // Output that cannot be relied on yields no observations (stale or unattributable evidence is invalidated, not kept).
  const observations = trust.length ? [] : [...analysis.observations].sort((a, b) => (obsKey(a) < obsKey(b) ? -1 : obsKey(a) > obsKey(b) ? 1 : 0));
  enforceLimit(registry.limits, "maxEvidenceItems", observations.length, `sensor ${sensorId} observations`);

  const failing = observations.filter((o) => isViolation(o, m.fail_on)).length;
  const summary = `${analysis.targets.length} unit(s) analyzed in-process by ${analyzer.analyzer_id}@${analyzer.version}; ${observations.length} raw observation(s), ${failing} violation(s) at fail_on=${m.fail_on}`;
  const status: SensorStatus = trust.length ? "INCONCLUSIVE" : failing > 0 ? "FAIL" : analysis.coverage.length ? "INCONCLUSIVE" : "PASS";
  return finish(status, [...trust, ...analysis.coverage, summary], {
    ...base, targets: [...analysis.targets].sort(byCodeUnit), deps, observations, in_process: record("COMPLETED", analysis.identity),
  });
}
