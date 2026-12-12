/**
 * CDAS Stage 11: OSV-Scanner Open-Source Vulnerability Sensor Adapter.
 * Governed by buildplan_updated_3.md (§29 reachability, §42 Fifth)
 * and CDAS-Stage-11-Full-Implementation-Prompt.md (§3.3).
 *
 * Invariants:
 * 1. Reachability is separate from vulnerability presence.
 * 2. If reachability evidence is unavailable, record UNKNOWN / NOT_DEMONSTRATED.
 * 3. Never infer unreachable from "no direct call found".
 * 4. Offline mode enforced; no unauthorized remote queries.
 */

import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import {
  createDependencyRecord,
  type NormalizedDependencyRecord,
  type ReachabilityStatus,
  type VulnerabilityRecord,
} from "./stage11-dependency-record.js";
import { STAGE11_RULE_IDS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { logSwallowed } from "@cdas/core";

export const OSV_CANDIDATE_CONFIGS = [
  "osv-scanner.toml",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "packages.lock.json",
  "conan.lock",
  "Cargo.lock",
  "pom.xml",
  "Pipfile.lock",
  "poetry.lock",
  "requirements.txt",
  "pdm.lock",
  "pylock.toml",
  "uv.lock",
] as const;

export const OSV_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE11_TOOL_IDS.OSV_SCANNER,
  version: "1",
  kind: "deterministic",
  description: "OSV-Scanner dependency vulnerability scanner with strict reachability separation.",
  rule_ids: [
    STAGE11_RULE_IDS.OSV_VULN,
    STAGE11_RULE_IDS.OSV_REACHABLE,
    STAGE11_RULE_IDS.OSV_UNREACHABLE,
  ],
  evidence_kind: "static",
  tool: { package: "osv-scanner", bin: "osv-scanner" },
  applies_to: {
    include: ["**/package-lock.json", "**/pnpm-lock.yaml", "**/yarn.lock", "**/packages.lock.json", "**/conan.lock", "**/Cargo.lock", "**/pom.xml", "**/Pipfile.lock", "**/poetry.lock", "**/requirements.txt", "**/pdm.lock", "**/pylock.toml", "**/uv.lock"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...OSV_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION"],
  required: false,
  timeout_ms: 180_000,
  max_output_bytes: 64 * 1024 * 1024,
  fail_on: "error",
};

export interface OsvVulnerabilityItem {
  id: string;
  summary?: string;
  details?: string;
  modified?: string;
  published?: string;
  database_specific?: {
    severity?: string;
  };
  severity?: Array<{ type: string; score: string }>;
  affected?: Array<{
    package?: { ecosystem?: string; name?: string; purl?: string };
    ranges?: Array<{ type: string; events?: Array<{ introduced?: string; fixed?: string }> }>;
    ecosystem_specific?: Record<string, unknown>;
    database_specific?: Record<string, unknown>;
  }>;
}

export interface OsvPackageItem {
  package: {
    name: string;
    version: string;
    ecosystem: string;
    purl?: string;
  };
  vulnerabilities?: OsvVulnerabilityItem[];
  call_analysis?: {
    reachable?: boolean;
    evidence?: string;
  };
}

export interface OsvScannerResult {
  source: {
    path: string;
    type: string;
  };
  packages?: OsvPackageItem[];
}

export interface OsvScannerReport {
  results?: OsvScannerResult[];
}

export function parseOsvOutput(rawOutput: string): {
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
    const report: OsvScannerReport = JSON.parse(trimmed);
    const results = report.results ?? [];

    for (const res of results) {
      const sourcePath = res.source?.path || "(unknown source)";
      const packages = res.packages ?? [];

      for (const pkg of packages) {
        const pkgName = pkg.package.name;
        const pkgVer = pkg.package.version;
        const ecoRaw = (pkg.package.ecosystem || "").toLowerCase();

        let ecosystem: NormalizedDependencyRecord["ecosystem"] = "unknown";
        if (ecoRaw.includes("npm")) ecosystem = "npm";
        else if (ecoRaw.includes("nuget")) ecosystem = "nuget";
        else if (ecoRaw.includes("conan")) ecosystem = "conan";
        else if (ecoRaw.includes("crates") || ecoRaw.includes("cargo")) ecosystem = "cargo";
        else if (ecoRaw.includes("pypi")) ecosystem = "pypi";

        const vulns: VulnerabilityRecord[] = [];
        const osvVulns = pkg.vulnerabilities ?? [];

        // Check if reachability analysis was performed
        let reachability: ReachabilityStatus = "NOT_DEMONSTRATED";
        if (pkg.call_analysis) {
          if (pkg.call_analysis.reachable === true) {
            reachability = "REACHABLE";
          } else if (pkg.call_analysis.reachable === false) {
            // Documented contract: lack of direct call != proof of unreachable
            reachability = "NOT_DEMONSTRATED";
          }
        }

        for (const ov of osvVulns) {
          const vulnId = ov.id;
          const sevScore = ov.database_specific?.severity ?? ov.severity?.[0]?.score ?? "UNKNOWN";

          // Extract fixed version if present
          let fixedVersion: string | null = null;
          for (const aff of ov.affected ?? []) {
            for (const r of aff.ranges ?? []) {
              for (const ev of r.events ?? []) {
                if (ev.fixed) {
                  fixedVersion = ev.fixed;
                  break;
                }
              }
            }
          }

          const vulnRec: VulnerabilityRecord = {
            id: vulnId,
            severity: sevScore,
            fixedVersion,
            reachability,
            fixAvailability: fixedVersion ? "AVAILABLE" : "UNKNOWN",
            sourceTool: STAGE11_TOOL_IDS.OSV_SCANNER,
            details: ov.summary ?? ov.details ?? undefined,
          };
          vulns.push(vulnRec);

          // Emit observation with reachability state clearly separated
          const reachabilityNote = reachability === "REACHABLE"
            ? " [REACHABLE]"
            : reachability === "NOT_DEMONSTRATED"
            ? " [NOT_DEMONSTRATED]"
            : " [UNKNOWN]";

          observations.push({
            rule: reachability === "REACHABLE" ? STAGE11_RULE_IDS.OSV_REACHABLE : STAGE11_RULE_IDS.OSV_VULN,
            severity: "error",
            message: `${vulnId} in ${pkgName}@${pkgVer} (${ecosystem})${reachabilityNote}. Fix: ${fixedVersion ?? "None reported"}`,
            location: { path: sourcePath, line: null, column: null },
          });
        }

        if (vulns.length > 0) {
          const depRec = createDependencyRecord({
            ecosystem,
            packageName: pkgName,
            resolvedVersion: pkgVer,
            sourceType: res.source?.type ?? "lockfile",
            sourceUrl: pkg.package.purl ?? undefined,
            vulnerabilities: vulns,
            evidence: {
              sourceFile: sourcePath,
              toolId: STAGE11_TOOL_IDS.OSV_SCANNER,
              databaseVersion: "osv.dev-offline",
            },
          });
          records.push(depRec);
        }
      }
    }
  } catch (err) { logSwallowed("supply_osv.eco_raw_failed", err);
    limitations.push(`OSV-Scanner output parsing error: ${(err as Error).message}`);
    observations.push({
      rule: STAGE11_RULE_IDS.OSV_VULN,
      severity: "error",
      message: `Failed to parse OSV-Scanner report: ${(err as Error).message}`,
      location: { path: "osv-scanner.json", line: null, column: null },
    });
  }

  return { observations, records, limitations };
}

/**
 * osv-scanner 1.9.0 offline-scan arguments (verified 2026-10-21 against the pinned binary: it has no `--offline` flag, which exits 127).
 * `--experimental-all-packages` lists every package it parsed, including those with no advisories, so coverage can be checked.
 * The local database directory is given by OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY (runner scannerDbScanConfig).
 */
export const OSV_OFFLINE_SCAN_ARGS = ["scan", "--experimental-offline", "--experimental-all-packages", "--format", "json"] as const;

export interface OsvCoverage {
  status: "COMPLETE" | "INCONCLUSIVE";
  reasons: string[];
  /** Source paths osv-scanner reports having parsed. */
  scannedSources: string[];
  /** Ecosystem -> number of packages osv-scanner parsed for it. */
  ecosystems: Record<string, number>;
}

/**
 * Did the scan actually cover everything? INCONCLUSIVE (never clean) when the output is missing or not an osv-scanner report, when an
 * expected lockfile was not parsed (osv-scanner silently skips formats it does not support, e.g. uv.lock and pylock.toml in 1.9.0), or
 * when a package's ecosystem had no supplied database: offline, osv-scanner lists such a package with no advisories, which would
 * otherwise look clean.
 */
export function osvCoverage(rawOutput: string, expectedSources: readonly string[], suppliedEcosystems: readonly string[]): OsvCoverage {
  const reasons: string[] = [];
  let report: OsvScannerReport;
  try {
    report = JSON.parse(rawOutput.trim()) as OsvScannerReport;
  } catch (e) { logSwallowed("supply_osv.osv_coverage_failed", e, {}, "INFO");
    return { status: "INCONCLUSIVE", reasons: [`osv-scanner output is not JSON: ${(e as Error).message}`], scannedSources: [], ecosystems: {} };
  }
  if (report === null || typeof report !== "object" || !Array.isArray(report.results))
    return { status: "INCONCLUSIVE", reasons: ["osv-scanner output has no results array; nothing can be shown to have been scanned"], scannedSources: [], ecosystems: {} };
  const scannedSources = report.results.map((r) => r.source?.path).filter((p): p is string => typeof p === "string");
  for (const want of expectedSources)
    if (!scannedSources.includes(want)) reasons.push(`${want} was not parsed by osv-scanner (unsupported format or unreadable); its dependencies were not checked`);
  const ecosystems: Record<string, number> = {};
  const uncovered: Record<string, string[]> = {};
  for (const r of report.results)
    for (const p of r.packages ?? []) {
      const eco = typeof p.package?.ecosystem === "string" ? p.package.ecosystem : "(no ecosystem)";
      ecosystems[eco] = (ecosystems[eco] ?? 0) + 1;
      if (!suppliedEcosystems.includes(eco)) (uncovered[eco] ??= []).push(`${p.package?.name ?? "?"}@${p.package?.version ?? "?"}`);
    }
  for (const [eco, pkgs] of Object.entries(uncovered).sort(([a], [b]) => (a < b ? -1 : 1)))
    reasons.push(`no ${eco} vulnerability database was supplied, so ${pkgs.length} ${eco} package(s) were not checked (${pkgs.slice(0, 5).join(", ")}${pkgs.length > 5 ? ", ..." : ""})`);
  return { status: reasons.length ? "INCONCLUSIVE" : "COMPLETE", reasons, scannedSources, ecosystems };
}

export const osvAdapter: SensorAdapter = {
  sensor_id: OSV_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, _config, targets) => [...OSV_OFFLINE_SCAN_ARGS, ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("osv-scanner", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    // Through this generic path CDAS does not know which databases were supplied, so coverage cannot be shown: never admissible.
    // The Stage 11 production path (stage11-review.ts) supplies the database and checks coverage with osvCoverage.
    const cov = osvCoverage(exec.stdout, [], []);
    const { observations } = parseOsvOutput(exec.stdout);
    return { trust: [`osv-scanner coverage INCONCLUSIVE: the supplied vulnerability databases and expected lockfiles are unknown on this path${cov.reasons.length ? `; ${cov.reasons.join("; ")}` : ""}`], coverage: [], observations };
  },
};

export const OSV_ADAPTER = osvAdapter;

