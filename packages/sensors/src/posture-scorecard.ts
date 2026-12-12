/**
 * CDAS Stage 11: OpenSSF Scorecard Supply-Chain Posture Sensor Adapter.
 * Governed by buildplan_updated_3.md (§31, §42 Fifth) and CDAS-Stage-11-Full-Implementation-Prompt.md (§3.5).
 *
 * Invariants:
 * 1. Inspects supported repository metadata and configured local evidence by default.
 * 2. Remote API/hosting checks require explicit authorization; otherwise reported as NOT_PERFORMED.
 * 3. Never rely solely on an aggregate score; preserve individual check names/results and provenance.
 * 4. Missing workflow or configuration is not a pass.
 */

import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE11_RULE_IDS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { logSwallowed } from "@cdas/core";

export const SCORECARD_CANDIDATE_CONFIGS = [
  ".scorecard.yml",
  ".scorecard.yaml",
  ".github/workflows",
  "SECURITY.md",
  ".gitignore",
  "package.json",
] as const;

export const SCORECARD_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE11_TOOL_IDS.SCORECARD,
  version: "1",
  kind: "deterministic",
  description: "OpenSSF Scorecard supply-chain posture analysis with local-only enforcement.",
  rule_ids: [STAGE11_RULE_IDS.SCORECARD_CHECK, STAGE11_RULE_IDS.SCORECARD_RISK],
  evidence_kind: "static",
  tool: { package: "scorecard", bin: "scorecard" },
  applies_to: {
    include: ["**/.github/workflows/*.yml", "**/.github/workflows/*.yaml", "**/SECURITY.md", "**/.gitignore", "**/package.json"],
    exclude: ["**/node_modules/**"],
  },
  config: { any_of: [...SCORECARD_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION"],
  required: false,
  timeout_ms: 180_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export interface ScorecardCheckResult {
  name: string;
  score: number; // 0 - 10, or -1 if not applicable
  reason: string;
  details?: string[];
  documentation?: { short?: string; url?: string };
}

export interface ScorecardReport {
  date?: string;
  repo?: { name?: string; commit?: string };
  scorecard?: { version?: string; commit?: string };
  score?: number;
  checks?: ScorecardCheckResult[];
}

export interface ScorecardPosture {
  score: number | null;
  checks: Array<{ name: string; score: number; reason?: string | undefined }>;
  timestamp?: string | undefined;
}

export function parseScorecardOutput(rawOutput: string): {
  observations: Observation[];
  checks: ScorecardCheckResult[];
  aggregateScore: number | null;
  posture: ScorecardPosture;
  limitations: string[];
} {
  const observations: Observation[] = [];
  const checks: ScorecardCheckResult[] = [];
  let aggregateScore: number | null = null;
  const limitations: string[] = [];

  const emptyPosture: ScorecardPosture = { score: null, checks: [] };

  const trimmed = rawOutput.trim();
  if (!trimmed || trimmed === "{}" || trimmed === "null") {
    return { observations, checks, aggregateScore, posture: emptyPosture, limitations };
  }

  let reportDate: string | undefined;
  try {
    const report: ScorecardReport = JSON.parse(trimmed);
    aggregateScore = typeof report.score === "number" ? report.score : null;
    if (report.date) reportDate = String(report.date);
    const rawChecks = report.checks ?? [];

    for (const c of rawChecks) {
      const checkName = c.name || "UNKNOWN_CHECK";
      const score = typeof c.score === "number" ? c.score : -1;
      const reason = c.reason || "";
      checks.push(c);

      // Low score (< 5) or explicit high risk triggers warning or error
      const isRisk = score >= 0 && score < 5;
      const severity = score === 0 ? "error" : isRisk ? "warning" : "suppressed";

      if (isRisk) {
        let ruleId: string = STAGE11_RULE_IDS.SCORECARD_RISK;
        const lowerName = checkName.toLowerCase();
        if (lowerName.includes("branch")) ruleId = STAGE11_RULE_IDS.SCORECARD_BRANCH_PROTECTION;
        else if (lowerName.includes("token") || lowerName.includes("permission")) ruleId = STAGE11_RULE_IDS.SCORECARD_TOKEN_PERMISSIONS;

        observations.push({
          rule: ruleId,
          severity,
          message: `Scorecard check [${checkName}]: Score ${score}/10. ${reason}`,
          location: { path: ".github/workflows", line: null, column: null },
        });
      }
    }
  } catch (err) { logSwallowed("posture_scorecard.parse_scorecard_output_failed", err);
    limitations.push(`Scorecard output parsing error: ${(err as Error).message}`);
    observations.push({
      rule: STAGE11_RULE_IDS.SCORECARD_CHECK,
      severity: "error",
      message: `Failed to parse Scorecard report: ${(err as Error).message}`,
      location: { path: "scorecard.json", line: null, column: null },
    });
  }

  const posture: ScorecardPosture = {
    score: aggregateScore,
    checks: checks.map((c) => ({ name: c.name, score: c.score, reason: c.reason })),
    timestamp: reportDate,
  };

  return { observations, checks, aggregateScore, posture, limitations };
}

export const scorecardAdapter: SensorAdapter = {
  sensor_id: SCORECARD_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, _config, targets) => ["--local", ...targets, "--format", "json"],
  interpret(exec, input): Interpretation {
    const trust = processTrust("scorecard", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseScorecardOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};

export const SCORECARD_ADAPTER = scorecardAdapter;

