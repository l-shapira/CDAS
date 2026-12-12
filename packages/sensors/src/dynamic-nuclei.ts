import { z } from "zod";
import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";
import { logSwallowed } from "@cdas/core";

export const NUCLEI_CANDIDATE_CONFIGS = [
  ".nuclei/config.yaml", "nuclei-config.yaml", ".nuclei.yaml", "nuclei.yaml",
] as const;

export const NUCLEI_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.NUCLEI,
  version: "1",
  kind: "deterministic",
  description: "Nuclei template-driven verification executed strictly as explicit test specifications.",
  rule_ids: [STAGE10_RULE_IDS.NUCLEI_SPEC_CHECK],
  evidence_kind: "static",
  tool: { package: "nuclei", bin: "nuclei" },
  applies_to: {
    include: ["**/*.yaml", "**/*.yml"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...NUCLEI_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export const NucleiFindingSchema = z.object({
  "template-id": z.string().min(1),
  info: z.object({
    name: z.string().optional(),
    severity: z.string().optional(),
    description: z.string().optional(),
  }).optional(),
  type: z.string().optional(),
  host: z.string().optional(),
  "matched-at": z.string().optional(),
  extracted_results: z.array(z.string()).optional(),
  ip: z.string().optional(),
  timestamp: z.string().optional(),
});
export type NucleiFinding = z.infer<typeof NucleiFindingSchema>;

export function parseNucleiJsonLines(output: string): { observations: Observation[]; findings: NucleiFinding[] } {
  const observations: Observation[] = [];
  const findings: NucleiFinding[] = [];
  const lines = output.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);

  for (const line of lines) {
    try {
      const json = JSON.parse(line);
      const parsed = NucleiFindingSchema.safeParse(json);
      if (parsed.success) {
        const f = parsed.data;
        findings.push(f);
        const sevStr = (f.info?.severity ?? "info").toLowerCase();
        const severity = sevStr === "critical" || sevStr === "high" || sevStr === "medium" ? "error" : "warning";
        const path = f["matched-at"] ?? f.host ?? "/";
        observations.push({
          rule: `NUCLEI-${f["template-id"]}`,
          severity,
          message: `Nuclei finding [${f["template-id"]}]: ${f.info?.name ?? f.type ?? "template match"} at ${path}`,
          location: { path, line: null, column: null },
        });
      }
    } catch (e) { logSwallowed("dynamic_nuclei.sev_str_failed", e);
      // Non-json lines ignored
    }
  }

  return { observations, findings };
}

export const nucleiAdapter: SensorAdapter = {
  sensor_id: NUCLEI_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config) => ["-config", config, "-jsonl", "-no-interactsh", "-offline", "-duc"],
  interpret(exec, input): Interpretation {
    const trust = processTrust("nuclei", exec, [0], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseNucleiJsonLines(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};
