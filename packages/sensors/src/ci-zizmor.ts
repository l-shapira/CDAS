/**
 * CDAS Stage 11: zizmor GitHub Actions CI Attack Surface Sensor Adapter.
 * Governed by buildplan_updated_3.md (§32, §42 Fifth) and CDAS-Stage-11-Full-Implementation-Prompt.md (§3.6).
 *
 * Invariants:
 * 1. Discover in-scope GitHub Actions workflow files deterministically.
 * 2. Analyze workflow files only; do not execute workflows or mutate files.
 * 3. Never automatically change permissions, pin actions, rewrite expressions, or modify workflows.
 * 4. Missing workflows may be NOT_APPLICABLE only with evidence that none exist.
 */

import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE11_RULE_IDS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { logSwallowed } from "@cdas/core";

export const ZIZMOR_CANDIDATE_CONFIGS = [
  ".github/workflows",
  ".github/workflows/ci.yml",
  ".github/workflows/main.yml",
  ".zizmor.yml",
  ".zizmor.yaml",
] as const;

export const ZIZMOR_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE11_TOOL_IDS.ZIZMOR,
  version: "1",
  kind: "deterministic",
  description: "zizmor static analyzer for GitHub Actions workflow attack surface (template injection, credential persistence, excessive permissions).",
  rule_ids: [
    STAGE11_RULE_IDS.ZIZMOR_WORKFLOW_INJECTION,
    STAGE11_RULE_IDS.ZIZMOR_EXCESSIVE_PERMISSIONS,
    STAGE11_RULE_IDS.ZIZMOR_CREDENTIAL_PERSISTENCE,
    STAGE11_RULE_IDS.ZIZMOR_ART_POISONING,
    STAGE11_RULE_IDS.ZIZMOR_UNPINNED_ACTION,
  ],
  evidence_kind: "static",
  tool: { package: "zizmor", bin: "zizmor" },
  applies_to: {
    include: [".github/workflows/*.yml", ".github/workflows/*.yaml"],
    exclude: ["**/node_modules/**"],
  },
  config: { any_of: [...ZIZMOR_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION"],
  required: false,
  timeout_ms: 120_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export interface ZizmorAlert {
  rule: string;
  desc?: string;
  description?: string;
  location?: {
    path?: string;
    line?: number;
    column?: number;
  };
  determinations?: Record<string, unknown>;
  severity?: string;
}

export interface ZizmorReport {
  alerts?: ZizmorAlert[];
}

export function parseZizmorOutput(rawOutput: string): {
  observations: Observation[];
  alerts: ZizmorAlert[];
  limitations: string[];
} {
  const observations: Observation[] = [];
  const alerts: ZizmorAlert[] = [];
  const limitations: string[] = [];

  const trimmed = rawOutput.trim();
  if (!trimmed || trimmed === "{}" || trimmed === "[]" || trimmed === "null") {
    return { observations, alerts, limitations };
  }

  try {
    let rawAlerts: ZizmorAlert[] = [];
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      rawAlerts = parsed;
    } else if (parsed && typeof parsed === "object" && Array.isArray((parsed as ZizmorReport).alerts)) {
      rawAlerts = (parsed as ZizmorReport).alerts!;
    }

    for (const a of rawAlerts) {
      const rule = a.rule || "unknown-rule";
      const desc = a.desc ?? a.description ?? "Workflow security finding";
      const path = a.location?.path || ".github/workflows";
      const line = typeof a.location?.line === "number" ? a.location.line : null;
      const column = typeof a.location?.column === "number" ? a.location.column : null;
      alerts.push(a);

      let ruleId: string = STAGE11_RULE_IDS.ZIZMOR_WORKFLOW_INJECTION;
      const ruleLower = rule.toLowerCase();
      if (ruleLower.includes("permission")) ruleId = STAGE11_RULE_IDS.ZIZMOR_EXCESSIVE_PERMISSIONS;
      else if (ruleLower.includes("credential") || ruleLower.includes("persist")) ruleId = STAGE11_RULE_IDS.ZIZMOR_CREDENTIAL_PERSISTENCE;
      else if (ruleLower.includes("art") || ruleLower.includes("poison")) ruleId = STAGE11_RULE_IDS.ZIZMOR_ART_POISONING;
      else if (ruleLower.includes("pin") || ruleLower.includes("unpinned")) ruleId = STAGE11_RULE_IDS.ZIZMOR_UNPINNED_ACTION;

      observations.push({
        rule: ruleId,
        severity: "error",
        message: `zizmor alert [${rule}]: ${desc} at ${path}${line ? `:${line}` : ""}`,
        location: { path, line, column },
      });
    }
  } catch (err) { logSwallowed("ci_zizmor.parse_zizmor_output_failed", err);
    limitations.push(`zizmor output parsing error: ${(err as Error).message}`);
    observations.push({
      rule: STAGE11_RULE_IDS.ZIZMOR_WORKFLOW_INJECTION,
      severity: "error",
      message: `Failed to parse zizmor report: ${(err as Error).message}`,
      location: { path: ".github/workflows", line: null, column: null },
    });
  }

  return { observations, alerts, limitations };
}

export const zizmorAdapter: SensorAdapter = {
  sensor_id: ZIZMOR_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, _config, targets) => ["--format", "json", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("zizmor", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseZizmorOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};

export const ZIZMOR_ADAPTER = zizmorAdapter;

