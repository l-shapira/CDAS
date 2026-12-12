/**
 * CDAS Stage 11: Dependency Record Schema, Secret Redaction, and Reconciliation Utilities.
 * Governed by buildplan_updated_3.md (§28–32, §42 Fifth, §29 reachability)
 * and CDAS-Stage-11-Full-Implementation-Prompt.md (§4).
 */

import { createHash } from "node:crypto";
import { STAGE11_SCHEMA_VERSIONS } from "./stage11-vocab.js";

export type DependencyClassification =
  | "direct"
  | "transitive"
  | "vendored"
  | "system"
  | "unknown";

export type ReachabilityStatus =
  | "REACHABLE"
  | "NOT_DEMONSTRATED"
  | "UNKNOWN";

export type FixAvailabilityStatus =
  | "AVAILABLE"
  | "UNAVAILABLE"
  | "UNKNOWN";

export interface VulnerabilityRecord {
  id: string; // CVE, GHSA, OSV, etc.
  severity: string; // Source-reported severity
  affectedRange?: string | undefined;
  fixedVersion?: string | null | undefined;
  reachability: ReachabilityStatus;
  fixAvailability: FixAvailabilityStatus;
  sourceTool: string;
  details?: string | undefined;
}

export interface DependencyEvidence {
  sourceFile: string;
  line?: number | null | undefined;
  fileDigest?: string | undefined;
  toolId: string;
  toolVersion?: string | undefined;
  databaseVersion?: string | undefined;
  runId?: string | undefined;
  outputDigest?: string | undefined;
  provenance?: Record<string, unknown> | undefined;
}

export interface DependencyConflict {
  sourceA: string;
  sourceB: string;
  field: string;
  valueA: unknown;
  valueB: unknown;
  description: string;
}

export interface NormalizedDependencyRecord {
  recordId: string;
  schemaVersion?: string;
  ecosystem: "npm" | "nuget" | "vcpkg" | "conan" | "cmake" | "cargo" | "pypi" | "vendored" | "unknown";
  packageName: string;
  classification?: DependencyClassification;
  declaredVersion?: string | null;
  resolvedVersion: string | null;
  sources?: string[];
  purl?: string;
  source?: {
    type: string;
    url?: string | undefined;
    commit?: string | undefined;
    digest?: string | undefined;
  };
  vulnerabilities: VulnerabilityRecord[];
  evidence?: DependencyEvidence;
  conflicts: Array<DependencyConflict | string>;
  limitations?: string[];
}


/**
 * Deterministically derives a unique record ID from ecosystem, package name, and resolved version.
 */
export function deriveRecordId(ecosystem: string, packageName: string, resolvedVersion: string | null): string {
  const normPkg = ecosystem === "npm" ? packageName.toLowerCase() : packageName;
  const normVer = resolvedVersion ?? "unresolved";
  return `dep:${ecosystem}:${normPkg}:${normVer}`;
}

/**
 * Redacts any detected secret string so that it NEVER appears in findings, evidence, reports, or test snapshots.
 * Returns an unforgeable redacted token containing an 8-character SHA-256 hash digest of the secret.
 */
export function redactSecretValue(secret: string): string {
  if (!secret) return "[REDACTED]";
  const hash = createHash("sha256").update(secret).digest("hex").slice(0, 8);
  return `[REDACTED:${hash}]`;
}

/**
 * Creates a normalized dependency record enforcing all Stage 11 invariants.
 */
export function createDependencyRecord(params: {
  ecosystem: NormalizedDependencyRecord["ecosystem"];
  packageName: string;
  classification?: DependencyClassification | undefined;
  declaredVersion?: string | null | undefined;
  resolvedVersion?: string | null | undefined;
  sourceType?: string | undefined;
  sourceUrl?: string | undefined;
  sourceCommit?: string | undefined;
  sourceDigest?: string | undefined;
  vulnerabilities?: VulnerabilityRecord[] | undefined;
  evidence: DependencyEvidence;
  conflicts?: Array<DependencyConflict | string> | undefined;
  limitations?: string[] | undefined;
}): NormalizedDependencyRecord {

  const resolvedVersion = params.resolvedVersion ?? null;
  const recordId = deriveRecordId(params.ecosystem, params.packageName, resolvedVersion);

  return {
    recordId,
    schemaVersion: STAGE11_SCHEMA_VERSIONS.DEPENDENCY_RECORD,
    ecosystem: params.ecosystem,
    packageName: params.packageName,
    classification: params.classification ?? "unknown",
    declaredVersion: params.declaredVersion ?? null,
    resolvedVersion,
    sources: [params.evidence.toolId],
    source: {
      type: params.sourceType ?? "manifest",
      ...(params.sourceUrl ? { url: params.sourceUrl } : {}),
      ...(params.sourceCommit ? { commit: params.sourceCommit } : {}),
      ...(params.sourceDigest ? { digest: params.sourceDigest } : {}),
    },
    vulnerabilities: params.vulnerabilities ?? [],
    evidence: params.evidence,
    conflicts: params.conflicts ?? [],
    limitations: params.limitations ?? [],
  };
}

function reconcileTwoRecords(
  primary: NormalizedDependencyRecord,
  secondary: NormalizedDependencyRecord
): NormalizedDependencyRecord {
  const mergedConflicts: Array<DependencyConflict | string> = [
    ...(primary.conflicts ?? []),
    ...(secondary.conflicts ?? []),
  ];
  const mergedLimitations = [
    ...new Set([...(primary.limitations ?? []), ...(secondary.limitations ?? [])]),
  ];
  const mergedSources = [
    ...new Set([
      ...(primary.sources ?? (primary.evidence ? [primary.evidence.toolId] : [])),
      ...(secondary.sources ?? (secondary.evidence ? [secondary.evidence.toolId] : [])),
    ]),
  ];

  // Check version discrepancies
  if (
    primary.resolvedVersion &&
    secondary.resolvedVersion &&
    primary.resolvedVersion !== secondary.resolvedVersion
  ) {
    const desc = `Resolved version mismatch for ${primary.packageName}: ${primary.resolvedVersion} vs ${secondary.resolvedVersion}`;
    mergedConflicts.push(desc);
  }

  // Merge vulnerabilities preserving all source observations
  const mergedVulns: VulnerabilityRecord[] = [...primary.vulnerabilities];

  for (const v2 of secondary.vulnerabilities) {
    const existing = mergedVulns.find((v) => v.id === v2.id);
    if (!existing) {
      mergedVulns.push(v2);
    } else {
      // Disagreement check on severity
      if (existing.severity.toUpperCase() !== v2.severity.toUpperCase()) {
        const desc = `Conflicting severities between sources for ${v2.id} on ${primary.packageName}: ${existing.severity} vs ${v2.severity}`;
        mergedConflicts.push(desc);
      }

      // Disagreement check on reachability
      if (existing.reachability !== v2.reachability) {
        const desc = `Conflicting reachabilities between sources for ${v2.id} on ${primary.packageName}: ${existing.reachability} vs ${v2.reachability}`;
        mergedConflicts.push(desc);
        if (existing.reachability === "NOT_DEMONSTRATED" || v2.reachability === "NOT_DEMONSTRATED") {
          existing.reachability = "UNKNOWN";
        }
      }

      // Check fixed version disagreement
      if (
        existing.fixedVersion &&
        v2.fixedVersion &&
        existing.fixedVersion !== v2.fixedVersion
      ) {
        const desc = `Fixed version disagreement for ${v2.id}: ${existing.fixedVersion} vs ${v2.fixedVersion}`;
        mergedConflicts.push(desc);
      }
    }
  }

  return {
    ...primary,
    sources: mergedSources,
    vulnerabilities: mergedVulns,
    conflicts: mergedConflicts,
    limitations: mergedLimitations,
  };
}

/**
 * Reconciles records for the same dependency from corroborating sources (e.g. OSV vs Dependency-Check vs Trivy).
 * Can be called with an array of records to group and reconcile, or with two individual records.
 */
export function reconcileDependencyRecords(
  records: NormalizedDependencyRecord[]
): NormalizedDependencyRecord[];
export function reconcileDependencyRecords(
  primary: NormalizedDependencyRecord,
  secondary: NormalizedDependencyRecord
): NormalizedDependencyRecord;
export function reconcileDependencyRecords(
  first: NormalizedDependencyRecord[] | NormalizedDependencyRecord,
  second?: NormalizedDependencyRecord
): NormalizedDependencyRecord[] | NormalizedDependencyRecord {
  if (Array.isArray(first)) {
    const map = new Map<string, NormalizedDependencyRecord>();
    for (const rec of first) {
      const key = rec.recordId || deriveRecordId(rec.ecosystem, rec.packageName, rec.resolvedVersion);
      const existing = map.get(key);
      if (!existing) {
        map.set(key, rec);
      } else {
        map.set(key, reconcileTwoRecords(existing, rec));
      }
    }
    return Array.from(map.values());
  }

  if (second) {
    return reconcileTwoRecords(first, second);
  }

  return first;
}
