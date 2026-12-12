import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";
import { logSwallowed } from "@cdas/core";

export const COVERLET_CANDIDATE_CONFIGS = [
  "coverage.json", "coverage.cobertura.xml", ".coverlet.json", "coverlet.json",
] as const;

export const COVERLET_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.COVERLET,
  version: "1",
  kind: "deterministic",
  description: "Coverlet .NET code coverage reporting line and branch metrics (never '% secure').",
  rule_ids: [STAGE10_RULE_IDS.COVERLET_COVERAGE],
  evidence_kind: "static",
  tool: { package: "coverlet.console", bin: "coverlet" },
  applies_to: {
    include: ["**/*.csproj", "**/*.fsproj", "coverage.json"],
    exclude: ["**/obj/**", "**/bin/**"],
  },
  config: { any_of: [...COVERLET_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export interface CoverletFileCoverage {
  path: string;
  lines_covered: number;
  lines_total: number;
  branches_covered: number;
  branches_total: number;
}

interface CoverletMethod {
  Lines?: Record<string, number>;
  Branches?: { Hits: number }[];
}

export function parseCoverletJson(rawJson: string): {
  observations: Observation[];
  summary: { total_lines: number; covered_lines: number; total_branches: number; covered_branches: number };
  files: CoverletFileCoverage[];
} {
  const observations: Observation[] = [];
  const files: CoverletFileCoverage[] = [];
  let total_lines = 0;
  let covered_lines = 0;
  let total_branches = 0;
  let covered_branches = 0;

  try {
    const data = JSON.parse(rawJson);
    const extract = (obj: unknown, currentFile: string): { file: string; method: CoverletMethod }[] => {
      const out: { file: string; method: CoverletMethod }[] = [];
      if (!obj || typeof obj !== "object") return out;
      for (const [key, val] of Object.entries(obj as Record<string, unknown>)) {
        if (val && typeof val === "object") {
          const v = val as Record<string, unknown>;
          if ("Lines" in v && typeof v.Lines === "object") {
            out.push({ file: currentFile, method: v as unknown as CoverletMethod });
          } else {
            const nextFile = key.endsWith(".cs") || key.endsWith(".fs") || key.includes("/") || key.includes("\\") ? key : currentFile;
            out.push(...extract(val, nextFile));
          }
        }
      }
      return out;
    };

    const methodsByFile = new Map<string, CoverletMethod[]>();
    for (const [, assemblyData] of Object.entries(data)) {
      const list = extract(assemblyData, "unknown.cs");
      for (const item of list) {
        const cur = methodsByFile.get(item.file) ?? [];
        cur.push(item.method);
        methodsByFile.set(item.file, cur);
      }
    }

    for (const [filePath, methods] of methodsByFile.entries()) {
      let fileLinesTot = 0;
      let fileLinesCov = 0;
      let fileBranchesTot = 0;
      let fileBranchesCov = 0;

      for (const methodData of methods) {
        if (methodData.Lines && typeof methodData.Lines === "object") {
          for (const [, hits] of Object.entries(methodData.Lines)) {
            fileLinesTot++;
            if (hits > 0) fileLinesCov++;
          }
        }
        if (methodData.Branches && Array.isArray(methodData.Branches)) {
          for (const b of methodData.Branches) {
            fileBranchesTot++;
            if (b.Hits > 0) fileBranchesCov++;
          }
        }
      }

      total_lines += fileLinesTot;
      covered_lines += fileLinesCov;
      total_branches += fileBranchesTot;
      covered_branches += fileBranchesCov;

      files.push({
        path: filePath,
        lines_covered: fileLinesCov,
        lines_total: fileLinesTot,
        branches_covered: fileBranchesCov,
        branches_total: fileBranchesTot,
      });

      observations.push({
        rule: "COVERLET-METRIC",
        severity: "warning",
        message: `Coverage for ${filePath}: ${fileLinesCov}/${fileLinesTot} lines, ${fileBranchesCov}/${fileBranchesTot} branches`,
        location: { path: filePath, line: null, column: null },
      });
    }
  } catch (e) { logSwallowed("coverage_coverlet.extract_failed", e);
    // Malformed JSON caught by caller
  }

  return { observations, summary: { total_lines, covered_lines, total_branches, covered_branches }, files };
}

export const coverletAdapter: SensorAdapter = {
  sensor_id: COVERLET_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config, targets) => ["--format", "json", "--target", config, "--", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("coverlet", exec, [0], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseCoverletJson(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};
