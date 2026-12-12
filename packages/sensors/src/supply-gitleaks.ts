/**
 * CDAS Stage 11: Gitleaks Secret Detection Sensor Adapter.
 * Governed by buildplan_updated_3.md (§28, §42 Fifth) and CDAS-Stage-11-Full-Implementation-Prompt.md (§3.1).
 *
 * Invariant: Never leak secret values into logs, MCP responses, reports, or test snapshots.
 * Candidate alert != confirmed secret (candidate/ambiguous is INCONCLUSIVE; confirmed is FAIL).
 */

import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { redactSecretValue } from "./stage11-dependency-record.js";
import { STAGE11_RULE_IDS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { logSwallowed } from "@cdas/core";

export const GITLEAKS_CANDIDATE_CONFIGS = [
  ".gitleaks.toml",
  "gitleaks.toml",
  ".gitleaksignore",
  "package.json",
  ".gitignore",
] as const;

export const GITLEAKS_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE11_TOOL_IDS.GITLEAKS,
  version: "1",
  kind: "deterministic",
  description: "Gitleaks secret and credential scanner with strict output redaction.",
  rule_ids: [STAGE11_RULE_IDS.GITLEAKS_SECRET],
  evidence_kind: "static",
  tool: { package: "gitleaks", bin: "gitleaks" },
  applies_to: {
    include: ["**/*"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**", "**/.git/**"],
  },
  config: { any_of: [...GITLEAKS_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION"],
  required: false,
  timeout_ms: 120_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export interface GitleaksFinding {
  RuleID: string;
  Description: string;
  StartLine: number;
  EndLine: number;
  StartColumn?: number;
  EndColumn?: number;
  Match: string;
  Secret: string;
  File: string;
  Commit?: string;
  Author?: string;
  Email?: string;
  Date?: string;
  Message?: string;
  Tags?: string[];
  Fingerprint?: string;
}

export interface NormalizedGitleaksFinding {
  ruleId: string;
  description: string;
  file: string;
  startLine: number;
  endLine: number;
  redactedSecret: string;
  redactedMatch: string;
  fingerprint?: string | undefined;
  isConfirmed: boolean;
  secret: string;
  status: "CONFIRMED_SECRET" | "CANDIDATE_SECRET";
  candidate: boolean;
}

/**
 * Normalizes Gitleaks JSON reports, enforcing complete secret redaction.
 * Raw secret and matching substrings are converted to cryptographic redaction tokens.
 */
export function parseGitleaksOutput(rawOutput: string): {
  observations: Observation[];
  findings: NormalizedGitleaksFinding[];
  limitations: string[];
} {
  const observations: Observation[] = [];
  const findings: NormalizedGitleaksFinding[] = [];
  const limitations: string[] = [];

  const trimmed = rawOutput.trim();
  if (!trimmed || trimmed === "[]") {
    return { observations, findings, limitations };
  }

  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (item && typeof item === "object") {
          const ruleId = String(item.RuleID || STAGE11_RULE_IDS.GITLEAKS_SECRET);
          const desc = String(item.Description || "Detected potential secret");
          const file = String(item.File || "(unknown file)");
          const startLine = typeof item.StartLine === "number" ? item.StartLine : 1;
          const endLine = typeof item.EndLine === "number" ? item.EndLine : startLine;
          const rawSecret = String(item.Secret || "");
          const rawMatch = String(item.Match || "");

          // Mandatory secret redaction
          const redactedSecret = redactSecretValue(rawSecret);
          const redactedMatch = rawSecret.length > 0 && rawMatch.includes(rawSecret)
            ? rawMatch.replace(rawSecret, redactedSecret)
            : redactSecretValue(rawMatch);

          // Raw scanner alerts are candidate secrets by default until confirmed
          const isConfirmed = false;

          findings.push({
            ruleId,
            description: desc,
            file,
            startLine,
            endLine,
            redactedSecret,
            redactedMatch,
            fingerprint: redactedSecret,
            isConfirmed,
            secret: redactedSecret,
            status: "CANDIDATE_SECRET",
            candidate: true,
          });

          observations.push({
            rule: STAGE11_RULE_IDS.GITLEAKS_SECRET,
            severity: isConfirmed ? "error" : "warning",
            message: `${desc} [Rule: ${ruleId}] in ${file}:${startLine}. Secret token: ${redactedSecret}`,
            location: { path: file, line: startLine, column: item.StartColumn ?? null },
          });
        }
      }
    }
  } catch (err) { logSwallowed("supply_gitleaks.parse_gitleaks_output_failed", err);
    limitations.push(`Failed to parse Gitleaks output: ${(err as Error).message}`);
    observations.push({
      rule: STAGE11_RULE_IDS.GITLEAKS_SECRET,
      severity: "error",
      message: `Failed to parse Gitleaks output: ${(err as Error).message}`,
      location: { path: "gitleaks.json", line: null, column: null },
    });
  }

  return { observations, findings, limitations };
}

export const gitleaksAdapter: SensorAdapter = {
  sensor_id: GITLEAKS_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, _config, targets) => ["detect", "--no-git", "--report-format", "json", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("gitleaks", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseGitleaksOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};

export const GITLEAKS_ADAPTER = gitleaksAdapter;

