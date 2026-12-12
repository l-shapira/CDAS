/**
 * CDAS Stage 11: OWASP Dependency-Check Corroborating Sensor Adapter.
 * Governed by buildplan_updated_3.md (§30, §42 Fifth) and CDAS-Stage-11-Full-Implementation-Prompt.md (§3.4).
 *
 * Invariant: Corroborating independent source. Disagreements must be preserved as explicit
 * conflicts, never silently selecting the more permissive result or discarding source evidence.
 */

import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import {
  createDependencyRecord,
  type NormalizedDependencyRecord,
  type VulnerabilityRecord,
} from "./stage11-dependency-record.js";
import { STAGE11_RULE_IDS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { logSwallowed } from "@cdas/core";

export const DEPCHECK_CANDIDATE_CONFIGS = [
  "dependency-check.json",
  "dependency-check-report.json",
  "dependency-check-report.xml",
  "build.gradle",
  "Project.csproj",
  "package.json",
] as const;

export const DEPCHECK_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE11_TOOL_IDS.DEPENDENCY_CHECK,
  version: "1",
  kind: "deterministic",
  description: "OWASP Dependency-Check corroborating SCA analyzer for .NET assemblies, npm, and native components.",
  rule_ids: [STAGE11_RULE_IDS.DEPCHECK_CVE, STAGE11_RULE_IDS.DEPCHECK_CONFLICT],
  evidence_kind: "static",
  tool: { package: "dependency-check", bin: "dependency-check" },
  applies_to: {
    include: ["**/*.csproj", "**/package.json", "**/vcpkg.json", "**/*.sln", "**/build.gradle", "**/Project.csproj"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...DEPCHECK_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 64 * 1024 * 1024,
  fail_on: "error",
};

export interface DepCheckVulnerability {
  name: string; // CVE ID
  severity?: string;
  cvssv3?: { baseScore?: number; baseSeverity?: string };
  cvssv2?: { score?: number; severity?: string };
  description?: string;
}

export interface DepCheckDependency {
  fileName: string;
  filePath: string;
  isVirtual?: boolean;
  vulnerabilities?: DepCheckVulnerability[];
  packages?: Array<{ id: string; confidence?: string }>;
}

export interface DepCheckReport {
  reportSchema?: string;
  dependencies?: DepCheckDependency[];
}

export function parseDepCheckOutput(rawOutput: string): {
  observations: Observation[];
  records: NormalizedDependencyRecord[];
  limitations: string[];
} {
  const observations: Observation[] = [];
  const records: NormalizedDependencyRecord[] = [];
  const limitations: string[] = [];

  const trimmed = rawOutput.trim();
  if (!trimmed || trimmed === "{}" || trimmed === "null") {
    return { observations, records, limitations };
  }

  try {
    const report: DepCheckReport = JSON.parse(trimmed);
    const deps = report.dependencies ?? [];

    for (const dep of deps) {
      const filePath = dep.filePath || dep.fileName || "unknown";
      const fileName = dep.fileName || "unknown";
      const vulns = dep.vulnerabilities ?? [];

      // Determine ecosystem from file path/extension
      let ecosystem: NormalizedDependencyRecord["ecosystem"] = "unknown";
      if (filePath.endsWith(".dll") || filePath.endsWith(".exe") || filePath.includes(".nuget")) ecosystem = "nuget";
      else if (filePath.includes("node_modules") || filePath.endsWith("package.json")) ecosystem = "npm";
      else if (filePath.endsWith(".so") || filePath.endsWith(".dylib") || filePath.endsWith(".a")) ecosystem = "vcpkg";

      const vulnRecords: VulnerabilityRecord[] = [];

      for (const v of vulns) {
        const cveId = v.name || "CVE-UNKNOWN";
        const severity = (v.cvssv3?.baseSeverity || v.severity || "MEDIUM").toUpperCase();

        vulnRecords.push({
          id: cveId,
          severity,
          reachability: "NOT_DEMONSTRATED",
          fixAvailability: "UNKNOWN",
          sourceTool: STAGE11_TOOL_IDS.DEPENDENCY_CHECK,
          details: v.description ?? undefined,
        });

        observations.push({
          rule: STAGE11_RULE_IDS.DEPCHECK_CVE,
          severity: severity === "CRITICAL" || severity === "HIGH" ? "error" : "warning",
          message: `[Corroboration] ${cveId} (${severity}) in ${fileName} [Path: ${filePath}]`,
          location: { path: filePath, line: null, column: null },
        });
      }

      if (vulnRecords.length > 0) {
        records.push(
          createDependencyRecord({
            ecosystem,
            packageName: fileName,
            vulnerabilities: vulnRecords,
            evidence: {
              sourceFile: filePath,
              toolId: STAGE11_TOOL_IDS.DEPENDENCY_CHECK,
              databaseVersion: "nvd-embedded",
            },
          })
        );
      }
    }
  } catch (err) { logSwallowed("supply_depcheck.severity_failed", err);
    limitations.push(`Dependency-Check output parsing error: ${(err as Error).message}`);
    observations.push({
      rule: STAGE11_RULE_IDS.DEPCHECK_CVE,
      severity: "error",
      message: `Failed to parse Dependency-Check report: ${(err as Error).message}`,
      location: { path: "dependency-check-report.json", line: null, column: null },
    });
  }

  return { observations, records, limitations };
}

export const depCheckAdapter: SensorAdapter = {
  sensor_id: DEPCHECK_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, _config, targets) => ["--scan", ...targets, "--format", "JSON"],
  interpret(exec, input): Interpretation {
    const trust = processTrust("dependency-check", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseDepCheckOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};

export const DEPCHECK_ADAPTER = depCheckAdapter;

