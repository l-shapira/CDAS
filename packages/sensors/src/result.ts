import { snapshotDeps } from "@cdas/store";
import type { SensorRegistry } from "./registry.js";
import type { SensorContext, SensorRun } from "./sensor.js";
import { SENSOR_RESULT_SCHEMA, SensorResultSchema, type SensorResult, type SensorStatus } from "./schemas.js";

/** INTERNAL (not exported from the package): builds schema-validated results for one sensor run. */
export function resultFactory(registry: SensorRegistry, sensorId: string, ctx: SensorContext) {
  const m = registry.describe(sensorId);
  const base = {
    schema: SENSOR_RESULT_SCHEMA, sensor_id: m.sensor_id, manifest_sha256: registry.manifestHash(sensorId), rule_ids: m.rule_ids,
    required: m.required, mode: ctx.mode, subject_hash: ctx.binding.subject_hash,
  } as const;
  return (status: SensorStatus, reasons: string[], rest: Partial<SensorResult> = {}, outputs: SensorRun["outputs"] = []): SensorRun => ({
    result: SensorResultSchema.parse({
      ...base, status, reasons, deps: snapshotDeps(ctx.binding, ["subject", "component:scope"]),
      tool: null, configuration: null, targets: [], invocations: [], observations: [], containment: "NOT_EXECUTED", ...rest,
    }),
    outputs,
  });
}
