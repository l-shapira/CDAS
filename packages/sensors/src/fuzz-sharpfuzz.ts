import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";

export const SHARPFUZZ_CANDIDATE_CONFIGS = [
  "SharpFuzz.json", "fuzz.json", "Directory.Build.props", "nuget.config",
] as const;

export const SHARPFUZZ_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.SHARPFUZZ,
  version: "1",
  kind: "deterministic",
  description: ".NET fuzz harness execution using SharpFuzz inside Stage 8 sandbox.",
  rule_ids: [STAGE10_RULE_IDS.SHARPFUZZ_HARNESS],
  evidence_kind: "static",
  tool: { package: "SharpFuzz.CommandLine", bin: "sharpfuzz" },
  applies_to: {
    include: ["**/*.csproj", "**/*.fsproj", "**/*Fuzz*.cs"],
    exclude: ["**/obj/**", "**/bin/**"],
  },
  config: { any_of: [...SHARPFUZZ_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 600_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export interface SharpFuzzCrashReport {
  exception: string;
  target_method: string;
  stack_trace?: string | undefined;
  reproducing_input_b64?: string | undefined;
}

export function parseSharpFuzzOutput(rawOutput: string): { observations: Observation[]; crashes: SharpFuzzCrashReport[] } {
  const observations: Observation[] = [];
  const crashes: SharpFuzzCrashReport[] = [];

  const lines = rawOutput.split(/\r?\n/);
  for (const line of lines) {
    const crashMatch = line.match(/(?:Unhandled exception:\s*)?((?:System\.)?[A-Za-z0-9.]+Exception(?::\s*.+)?)/i);
    if (crashMatch) {
      const ex = crashMatch[1] ?? line.trim();
      crashes.push({ exception: ex, target_method: "FuzzTarget" });
      observations.push({
        rule: "SHARPFUZZ-CRASH",
        severity: "error",
        message: `SharpFuzz fuzz target crashed: ${ex}`,
        location: { path: "fuzz-target", line: null, column: null },
      });
    }
  }

  return { observations, crashes };
}

export const sharpFuzzAdapter: SensorAdapter = {
  sensor_id: SHARPFUZZ_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config, targets) => ["run", "--config", config, "--", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("sharpfuzz", exec, [0], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseSharpFuzzOutput(exec.stdout + "\n" + exec.stderr);
    return { trust: [], coverage: [], observations };
  },
};
