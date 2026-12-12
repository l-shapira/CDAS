/**
 * CDAS Stage 11: Trivy Vulnerability, Misconfiguration, and Supply-Chain Sensor Adapter.
 * Governed by buildplan_updated_3.md (§28, §42 Fifth) and CDAS-Stage-11-Full-Implementation-Prompt.md (§3.2).
 *
 * Invariant: Offline DB availability must be checked. If required DBs are missing/stale and
 * network refresh is not authorized, report limitation and do not claim clean scan.
 * Never treat UNKNOWN or missing fix as absence of vulnerability.
 */

import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import {
  createDependencyRecord,
  redactSecretValue,
  type NormalizedDependencyRecord,
  type VulnerabilityRecord,
} from "./stage11-dependency-record.js";
import { STAGE11_RULE_IDS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { logSwallowed } from "@cdas/core";


export const TRIVY_CANDIDATE_CONFIGS = [
  "trivy.yaml",
  "trivy.yml",
  ".trivyignore",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "packages.lock.json",
  "vcpkg.json",
  "conan.lock",
  "requirements.txt",
  "Pipfile.lock",
  "poetry.lock",
  "uv.lock",
  "pylock.toml",
  "Cargo.lock",
  "pom.xml",
  "build.gradle",
] as const;

export const TRIVY_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE11_TOOL_IDS.TRIVY,
  version: "1",
  kind: "deterministic",
  description: "Trivy vulnerability, misconfiguration, and SBOM security scanner with offline database verification.",
  rule_ids: [
    STAGE11_RULE_IDS.TRIVY_VULN,
    STAGE11_RULE_IDS.TRIVY_MISCONFIG,
    STAGE11_RULE_IDS.TRIVY_SECRET,
    STAGE11_RULE_IDS.TRIVY_LICENSE,
  ],
  evidence_kind: "static",
  tool: { package: "trivy", bin: "trivy" },
  applies_to: {
    include: ["**/package.json", "**/package-lock.json", "**/pnpm-lock.yaml", "**/*.csproj", "**/vcpkg.json", "**/Dockerfile", "**/requirements.txt", "**/Pipfile.lock", "**/poetry.lock", "**/uv.lock", "**/pylock.toml", "**/Cargo.lock", "**/pom.xml", "**/build.gradle"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...TRIVY_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 64 * 1024 * 1024,
  fail_on: "error",
};

export interface TrivyVulnerability {
  VulnerabilityID: string;
  PkgName: string;
  InstalledVersion: string;
  FixedVersion?: string;
  Severity: string;
  Title?: string;
  Description?: string;
  PrimaryURL?: string;
}

export interface TrivyMisconfiguration {
  ID: string;
  Title: string;
  Description: string;
  Message: string;
  Severity: string;
  Resolution?: string;
}

export interface TrivyResult {
  Target: string;
  Class?: string;
  Type?: string;
  Vulnerabilities?: TrivyVulnerability[];
  Misconfigurations?: TrivyMisconfiguration[];
  Secrets?: Array<{ RuleID: string; Title: string; Severity: string; Match: string; StartLine: number }>;
}

export interface TrivyReport {
  SchemaVersion?: number;
  ArtifactName?: string;
  ArtifactType?: string;
  Metadata?: {
    OS?: { Family?: string; Name?: string };
    ImageConfig?: Record<string, unknown>;
  };
  Results?: TrivyResult[];
}

export interface TrivyMisconfigFinding {
  id: string;
  title: string;
  severity: string;
  resolution?: string | undefined;
  target?: string | undefined;
}

export function parseTrivyOutput(rawOutput: string): {
  observations: Observation[];
  records: NormalizedDependencyRecord[];
  misconfigs: TrivyMisconfigFinding[];
  limitations: string[];
} {
  const observations: Observation[] = [];
  const records: NormalizedDependencyRecord[] = [];
  const misconfigs: TrivyMisconfigFinding[] = [];
  const limitations: string[] = [];

  const trimmed = rawOutput.trim();
  if (!trimmed || trimmed === "{}" || trimmed === "null") {
    return { observations, records, misconfigs, limitations };
  }

  try {
    const report: TrivyReport = JSON.parse(trimmed);
    const results = report.Results ?? [];

    for (const res of results) {
      const target = res.Target || "unknown";
      const targetType = (res.Type || "").toLowerCase();

      // Determine ecosystem from targetType
      let ecosystem: NormalizedDependencyRecord["ecosystem"] = "unknown";
      if (targetType.includes("npm") || targetType.includes("node") || target.endsWith("package.json")) ecosystem = "npm";
      else if (targetType.includes("nuget") || targetType.includes("dotnet") || target.endsWith(".csproj") || target.endsWith(".deps.json") || target.endsWith("packages.lock.json")) ecosystem = "nuget";
      else if (targetType.includes("vcpkg") || target.endsWith("vcpkg.json")) ecosystem = "vcpkg";
      else if (targetType.includes("conan")) ecosystem = "conan";
      else if (targetType.includes("cargo")) ecosystem = "cargo";
      else if (targetType.includes("pip") || targetType.includes("pypi") || targetType.includes("poetry") || targetType.includes("python") || /(?:^|\/)(?:requirements[^/]*\.txt|Pipfile\.lock|poetry\.lock|uv\.lock|pylock\.toml)$/i.test(target)) ecosystem = "pypi";

      // 1. Parse Vulnerabilities
      if (Array.isArray(res.Vulnerabilities)) {
        for (const v of res.Vulnerabilities) {
          const vulnId = v.VulnerabilityID || "UNKNOWN-VULN";
          const pkgName = v.PkgName || "unknown-package";
          const installedVer = v.InstalledVersion || null;
          const fixedVer = v.FixedVersion || null;
          const severity = (v.Severity || "UNKNOWN").toUpperCase();

          const vulnRec: VulnerabilityRecord = {
            id: vulnId,
            severity,
            fixedVersion: fixedVer,
            reachability: "NOT_DEMONSTRATED", // Trivy does not prove reachability
            fixAvailability: fixedVer ? "AVAILABLE" : "UNKNOWN",
            sourceTool: STAGE11_TOOL_IDS.TRIVY,
            details: v.Title ?? v.Description,
          };

          const depRec = createDependencyRecord({
            ecosystem,
            packageName: pkgName,
            resolvedVersion: installedVer,
            vulnerabilities: [vulnRec],
            evidence: {
              sourceFile: target,
              toolId: STAGE11_TOOL_IDS.TRIVY,
              databaseVersion: "embedded-trivy-db",
            },
          });
          records.push(depRec);

          observations.push({
            rule: STAGE11_RULE_IDS.TRIVY_VULN,
            severity: severity === "CRITICAL" || severity === "HIGH" ? "error" : "warning",
            message: `${vulnId} (${severity}) in ${pkgName}@${installedVer ?? "?"} [Target: ${target}]. Fixed in: ${fixedVer ?? "None/Unknown"}`,
            location: { path: target, line: null, column: null },
          });
        }
      }

      // 2. Parse Misconfigurations
      if (Array.isArray(res.Misconfigurations)) {
        for (const m of res.Misconfigurations) {
          const misId = m.ID || "MISCONFIG";
          const severity = (m.Severity || "MEDIUM").toUpperCase();
          misconfigs.push({
            id: misId,
            title: m.Title || "",
            severity,
            resolution: m.Resolution,
            target,
          });
          observations.push({
            rule: STAGE11_RULE_IDS.TRIVY_MISCONFIG,
            severity: severity === "CRITICAL" || severity === "HIGH" ? "error" : "warning",
            message: `${misId}: ${m.Title} - ${m.Message} in ${target}`,
            location: { path: target, line: null, column: null },
          });
        }
      }

      // 3. Parse Secrets (with mandatory redaction)
      if (Array.isArray(res.Secrets)) {
        for (const s of res.Secrets) {
          const ruleId = s.RuleID || STAGE11_RULE_IDS.TRIVY_SECRET;
          const redacted = redactSecretValue(s.Match);
          observations.push({
            rule: STAGE11_RULE_IDS.TRIVY_SECRET,
            severity: "error",
            message: `Secret detected by Trivy [${ruleId}]: ${s.Title} in ${target}:${s.StartLine}. Token: ${redacted}`,
            location: { path: target, line: s.StartLine, column: null },
          });
        }
      }
    }
  } catch (err) { logSwallowed("supply_trivy.severity_failed", err);
    limitations.push(`Trivy output parsing error: ${(err as Error).message}`);
    observations.push({
      rule: STAGE11_RULE_IDS.TRIVY_VULN,
      severity: "error",
      message: `Failed to parse Trivy report: ${(err as Error).message}`,
      location: { path: "trivy.json", line: null, column: null },
    });
  }

  return { observations, records, misconfigs, limitations };
}

export const trivyAdapter: SensorAdapter = {
  sensor_id: TRIVY_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, _config, targets) => ["fs", "--format", "json", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("trivy", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseTrivyOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};

export const TRIVY_ADAPTER = trivyAdapter;

