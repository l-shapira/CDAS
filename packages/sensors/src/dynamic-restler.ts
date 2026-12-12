import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";
import { logSwallowed } from "@cdas/core";

export const RESTLER_CANDIDATE_CONFIGS = [
  "openapi.json", "openapi.yaml", "openapi.yml",
  "swagger.json", "swagger.yaml", "swagger.yml",
  "docs/openapi.json", "docs/openapi.yaml", "api/openapi.json",
] as const;

export const RESTLER_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.RESTLER,
  version: "1",
  kind: "deterministic",
  description: "RESTler stateful API fuzzing against OpenAPI specifications on authorized local fixtures.",
  rule_ids: [STAGE10_RULE_IDS.RESTLER_API_STATE],
  evidence_kind: "static",
  tool: { package: "restler-fuzzer", bin: "restler" },
  applies_to: {
    include: ["**/*.json", "**/*.yaml", "**/*.yml"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...RESTLER_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 600_000,
  max_output_bytes: 64 * 1024 * 1024,
  fail_on: "error",
};

export interface RestlerBugReport {
  bug_type: string;
  endpoint: string;
  verb: string;
  status_code?: number | undefined;
  reproduction_sequence?: string[] | undefined;
  details?: string | undefined;
}

export function parseRestlerOutput(rawOutput: string): { observations: Observation[]; bugs: RestlerBugReport[] } {
  const observations: Observation[] = [];
  const bugs: RestlerBugReport[] = [];

  try {
    const parsed = JSON.parse(rawOutput);
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (item && typeof item === "object") {
          const bugType = String(item.bug_type ?? item.type ?? "RESTlerFailure");
          const endpoint = String(item.endpoint ?? item.path ?? "/");
          const verb = String(item.verb ?? item.method ?? "GET").toUpperCase();
          const code = typeof item.status_code === "number" ? item.status_code : undefined;
          bugs.push({ bug_type: bugType, endpoint, verb, status_code: code, details: item.details });
          observations.push({
            rule: `RESTLER-${bugType}`,
            severity: "error",
            message: `RESTler stateful checker detected ${bugType} on ${verb} ${endpoint}${code ? ` (status ${code})` : ""}`,
            location: { path: endpoint, line: null, column: null },
          });
        }
      }
      return { observations, bugs };
    }
  } catch (e) { logSwallowed("dynamic_restler.parse_restler_output_failed", e);
    const lines = rawOutput.split(/\r?\n/);
    for (const l of lines) {
      const bugMatch = l.match(/BugBucket:\s*([A-Za-z0-9_]+)\s+([A-Z]+)\s+([^\s]+)(?:\s+(\d{3}))?/i);
      if (bugMatch) {
        const [, bugType, verb, endpoint, code] = bugMatch;
        const statusCode = code ? parseInt(code, 10) : undefined;
        bugs.push({ bug_type: bugType!, endpoint: endpoint!, verb: verb!, status_code: statusCode });
        observations.push({
          rule: `RESTLER-${bugType}`,
          severity: "error",
          message: `RESTler bug: ${bugType} on ${verb} ${endpoint}${statusCode ? ` [${statusCode}]` : ""}`,
          location: { path: endpoint!, line: null, column: null },
        });
      }
    }
  }

  return { observations, bugs };
}

export const restlerAdapter: SensorAdapter = {
  sensor_id: RESTLER_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config) => ["fuzz", "--grammar_schema", config, "--settings", "restler_settings.json"],
  interpret(exec, input): Interpretation {
    const trust = processTrust("restler", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseRestlerOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};
