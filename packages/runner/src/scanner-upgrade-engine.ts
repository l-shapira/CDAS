/**
 * CDAS Scanner Upgrade Engine.
 * Governed by upgrade_rules.txt (CDAS Scanner Upgrade Ruleset).
 *
 * Evaluates upgrade triggers deterministically at launch and check requests,
 * resolves upgrade paths from approved catalogs, records auditable decisions,
 * and feeds Gate F fail-closed enforcement.
 */

import { severitiesAtOrAbove } from "./advisory-verifier.js";

export const SCANNER_UPGRADE_AUDIT_SCHEMA = "cdas.scanner_upgrade_audit_record.v1" as const;

export type UpgradeTriggerKind =
  | "BLOCKING_VULNERABILITY"
  | "CAPABILITY_GAP"
  | "MANIFEST_INCOMPATIBILITY"
  | "DATABASE_INCOMPATIBILITY"
  | "SUPPLY_CHAIN_VERIFICATION_FAILURE";

export type UpgradeResolutionStatus =
  | "RETAIN_PIN"
  | "UPGRADE_REQUIRED"
  | "BLOCKED_NO_ACCEPTABLE_CANDIDATE"
  | "BLOCKED_CATALOG_UNVERIFIED"
  | "UPGRADE_PENDING_VALIDATION";

export interface UpgradeTriggerEvaluation {
  trigger: UpgradeTriggerKind;
  tripped: boolean;
  detail: string;
}

export interface ScannerCandidateManifest {
  toolId: string;
  version: string;
  imageDigest: string; // Content-addressed sha256
  provenance: {
    verified: boolean;
    signerOrIssuer?: string | undefined;
    slsaLevel?: number | undefined;
  };
  supportedCapabilities: string[]; // e.g. ["CVSS_V3", "CVSS_V4", "REACHABILITY_ANALYSIS"]
  supportedManifestFormats: string[]; // e.g. ["package-lock.json:v2", "package-lock.json:v3"]
  databaseSchemaVersion: number;
  knownVulnerabilities: Array<{
    id: string;
    severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  }>;
  validationStatus: "VALIDATED" | "PENDING_VALIDATION" | "VALIDATION_FAILED";
}

export interface ScannerCatalog {
  catalogVersion: string;
  verifiedAt: string;
  isCatalogValid: boolean;
  candidates: ScannerCandidateManifest[];
}

export interface ScannerUpgradeEvaluationContext {
  targetManifests: string[];
  requiredCapabilities?: string[] | undefined;
  databaseStatus?: {
    isCompatible: boolean;
    isFresh: boolean;
    schemaVersion: number;
  } | undefined;
  artifactVerification?: {
    digestMatches: boolean;
    signatureVerified: boolean;
  } | undefined;
  toolchainVulnerabilities?: Array<{
    tool: string;
    advisoryId: string;
    severity: string;
  }> | undefined;
  policySeverityThreshold?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | undefined;
  systemTimestamp?: string | undefined;
}

export interface ScannerUpgradeAuditRecord {
  schema: typeof SCANNER_UPGRADE_AUDIT_SCHEMA;
  toolId: string;
  timestamp: string;
  policyVersion: number;
  catalogVersion: string;
  currentPin: {
    version: string;
    imageDigest: string;
  };
  triggers: UpgradeTriggerEvaluation[];
  proposedPin?: {
    version: string;
    imageDigest: string;
  } | undefined;
  provenanceVerification: {
    verified: boolean;
    detail: string;
  };
  databaseStatus: {
    compatible: boolean;
    fresh: boolean;
  };
  validationStatus: "VALIDATED" | "PENDING_VALIDATION" | "NOT_APPLICABLE";
  resolution: UpgradeResolutionStatus;
  gateEffect: "BLOCKING" | "NEUTRAL";
  auditReason: string;
}

/**
 * Semver comparison: returns positive if vA > vB, negative if vA < vB, 0 if equal.
 */
export function compareToolVersions(vA: string, vB: string): number {
  const parse = (v: string) => {
    const clean = v.replace(/^v/, "").split("-")[0] || "0";
    return clean.split(".").map((n) => parseInt(n, 10) || 0);
  };
  const partsA = parse(vA);
  const partsB = parse(vB);
  const len = Math.max(partsA.length, partsB.length);
  for (let i = 0; i < len; i++) {
    const a = partsA[i] ?? 0;
    const b = partsB[i] ?? 0;
    if (a !== b) return a - b;
  }
  return 0;
}

/**
 * Evaluates upgrade triggers and deterministically computes resolution path
 * adhering to upgrade_rules.txt.
 */
export function evaluateScannerUpgrade(
  current: ScannerCandidateManifest,
  catalog: ScannerCatalog,
  ctx: ScannerUpgradeEvaluationContext,
  policyVersion = 1
): ScannerUpgradeAuditRecord {
  const timestamp = ctx.systemTimestamp ?? "2026-10-19T12:00:00.000Z";
  const triggers: UpgradeTriggerEvaluation[] = [];

  // Trigger 1: Blocking vulnerability
  const threshold = ctx.policySeverityThreshold ?? "HIGH";
  const blockingSeverities: string[] = severitiesAtOrAbove(threshold);
  const toolVulns = (ctx.toolchainVulnerabilities ?? []).filter(
    (v) => (v.tool.toLowerCase().includes(current.toolId.toLowerCase()) || current.toolId.includes(v.tool)) &&
      blockingSeverities.includes(v.severity.toUpperCase())
  );
  const unacceptedManifestVulns = current.knownVulnerabilities.filter((v) => blockingSeverities.includes(v.severity));
  const hasVuln = toolVulns.length > 0 || unacceptedManifestVulns.length > 0;
  const allVulnIds = [...toolVulns.map((v) => v.advisoryId), ...unacceptedManifestVulns.map((v) => v.id)];
  triggers.push({
    trigger: "BLOCKING_VULNERABILITY",
    tripped: hasVuln,
    detail: hasVuln
      ? `Pinned tool has unaccepted vulnerability: ${allVulnIds.join(", ") || "manifest vulnerability"}`
      : "Zero blocking vulnerabilities in toolchain",
  });

  // Trigger 2: Capability gap
  const requiredCaps = ctx.requiredCapabilities ?? [];
  const missingCaps = requiredCaps.filter((cap) => !current.supportedCapabilities.includes(cap));
  const hasCapGap = missingCaps.length > 0;
  triggers.push({
    trigger: "CAPABILITY_GAP",
    tripped: hasCapGap,
    detail: hasCapGap
      ? `Lacks required capability standard: ${missingCaps.join(", ")}`
      : "All required capabilities satisfied",
  });

  // Trigger 3: Manifest incompatibility
  const targetManifests = ctx.targetManifests ?? [];
  const unsupportedManifests = targetManifests.filter(
    (m) => current.supportedManifestFormats.length > 0 && !current.supportedManifestFormats.some((fmt) => fmt.startsWith(m.split(":")[0] || ""))
  );
  const hasManifestIncompat = unsupportedManifests.length > 0;
  triggers.push({
    trigger: "MANIFEST_INCOMPATIBILITY",
    tripped: hasManifestIncompat,
    detail: hasManifestIncompat
      ? `Cannot parse target manifests: ${unsupportedManifests.join(", ")}`
      : "Target manifest formats supported",
  });

  // Trigger 4: Database incompatibility
  const dbStatus = ctx.databaseStatus ?? { isCompatible: true, isFresh: true, schemaVersion: current.databaseSchemaVersion };
  const hasDbIncompat = !dbStatus.isCompatible || !dbStatus.isFresh || dbStatus.schemaVersion !== current.databaseSchemaVersion;
  triggers.push({
    trigger: "DATABASE_INCOMPATIBILITY",
    tripped: hasDbIncompat,
    detail: hasDbIncompat
      ? `Vulnerability database incompatible or stale: compatible=${String(dbStatus.isCompatible)}, fresh=${String(dbStatus.isFresh)}, schema=${dbStatus.schemaVersion}`
      : "Database schema compatible and verified fresh",
  });

  // Trigger 5: Supply-chain verification failure
  const artifactVer = ctx.artifactVerification ?? { digestMatches: true, signatureVerified: current.provenance.verified };
  const hasSupplyChainFailure = !artifactVer.digestMatches || !artifactVer.signatureVerified || !current.provenance.verified;
  triggers.push({
    trigger: "SUPPLY_CHAIN_VERIFICATION_FAILURE",
    tripped: hasSupplyChainFailure,
    detail: hasSupplyChainFailure
      ? `Artifact provenance or digest verification failed: digestMatches=${String(artifactVer.digestMatches)}, signatureVerified=${String(artifactVer.signatureVerified)}, provenanceVerified=${String(current.provenance.verified)}`
      : "Artifact digest and provenance signature verified",
  });

  const anyTripped = triggers.some((t) => t.tripped);

  // If no upgrade trigger exists -> RETAIN_PIN
  if (!anyTripped) {
    return {
      schema: SCANNER_UPGRADE_AUDIT_SCHEMA,
      toolId: current.toolId,
      timestamp,
      policyVersion,
      catalogVersion: catalog.catalogVersion,
      currentPin: { version: current.version, imageDigest: current.imageDigest },
      triggers,
      provenanceVerification: { verified: true, detail: "Pinned artifact signature and provenance verified" },
      databaseStatus: { compatible: true, fresh: true },
      validationStatus: "NOT_APPLICABLE",
      resolution: "RETAIN_PIN",
      gateEffect: "NEUTRAL",
      auditReason: "All mandatory upgrade conditions verified; pin retained under policy (does not imply scan pass)",
    };
  }

  // Trigger tripped: Check catalog validity
  if (!catalog.isCatalogValid || !catalog.catalogVersion) {
    return {
      schema: SCANNER_UPGRADE_AUDIT_SCHEMA,
      toolId: current.toolId,
      timestamp,
      policyVersion,
      catalogVersion: catalog.catalogVersion || "(missing)",
      currentPin: { version: current.version, imageDigest: current.imageDigest },
      triggers,
      provenanceVerification: { verified: false, detail: "Catalog is unverified, missing, or invalid" },
      databaseStatus: { compatible: dbStatus.isCompatible, fresh: dbStatus.isFresh },
      validationStatus: "NOT_APPLICABLE",
      resolution: "BLOCKED_CATALOG_UNVERIFIED",
      gateEffect: "BLOCKING",
      auditReason: "Upgrade required by trigger, but catalog identity or verification evidence is missing or invalid",
    };
  }

  // Filter candidates for eligibility: must satisfy ALL mandatory requirements
  // Rule: Never select a candidate solely because it has highest version. Filter for eligibility first.
  const eligibleCandidates = catalog.candidates.filter((cand) => {
    if (cand.toolId !== current.toolId) return false;
    // Must have verified provenance and valid sha256 digest
    if (!cand.provenance.verified || !cand.imageDigest.includes("sha256:")) return false;
    // Must have zero blocking vulnerabilities
    if (cand.knownVulnerabilities.some((v) => blockingSeverities.includes(v.severity))) return false;
    // Must satisfy all required capability standards
    if (!requiredCaps.every((req) => cand.supportedCapabilities.includes(req))) return false;
    // Must support target manifest formats
    if (!targetManifests.every((tm) => cand.supportedManifestFormats.some((fmt) => fmt.startsWith(tm.split(":")[0] || "")))) return false;
    // Must be compatible with database schema
    if (dbStatus && cand.databaseSchemaVersion < dbStatus.schemaVersion) return false;
    // Must be newer than current version
    return compareToolVersions(cand.version, current.version) > 0;
  });

  if (eligibleCandidates.length === 0) {
    return {
      schema: SCANNER_UPGRADE_AUDIT_SCHEMA,
      toolId: current.toolId,
      timestamp,
      policyVersion,
      catalogVersion: catalog.catalogVersion,
      currentPin: { version: current.version, imageDigest: current.imageDigest },
      triggers,
      provenanceVerification: { verified: current.provenance.verified, detail: "No eligible candidate in catalog satisfies all mandatory requirements" },
      databaseStatus: { compatible: dbStatus.isCompatible, fresh: dbStatus.isFresh },
      validationStatus: "NOT_APPLICABLE",
      resolution: "BLOCKED_NO_ACCEPTABLE_CANDIDATE",
      gateEffect: "BLOCKING",
      auditReason: "No acceptable upgrade candidate found: mandatory condition failed, but no catalog candidate satisfies all security, capability, and compatibility rules",
    };
  }

  // Deterministically sort eligible candidates: earliest valid version (or highest verified version among eligible)
  eligibleCandidates.sort((a, b) => compareToolVersions(a.version, b.version));
  const selectedCandidate = eligibleCandidates[eligibleCandidates.length - 1]!;

  if (selectedCandidate.validationStatus === "PENDING_VALIDATION") {
    return {
      schema: SCANNER_UPGRADE_AUDIT_SCHEMA,
      toolId: current.toolId,
      timestamp,
      policyVersion,
      catalogVersion: catalog.catalogVersion,
      currentPin: { version: current.version, imageDigest: current.imageDigest },
      triggers,
      proposedPin: { version: selectedCandidate.version, imageDigest: selectedCandidate.imageDigest },
      provenanceVerification: { verified: selectedCandidate.provenance.verified, detail: `Candidate ${selectedCandidate.version} provenance verified` },
      databaseStatus: { compatible: true, fresh: true },
      validationStatus: "PENDING_VALIDATION",
      resolution: "UPGRADE_PENDING_VALIDATION",
      gateEffect: "BLOCKING",
      auditReason: `Candidate ${selectedCandidate.version} selected but pending required integration/regression validation`,
    };
  }

  return {
    schema: SCANNER_UPGRADE_AUDIT_SCHEMA,
    toolId: current.toolId,
    timestamp,
    policyVersion,
    catalogVersion: catalog.catalogVersion,
    currentPin: { version: current.version, imageDigest: current.imageDigest },
    triggers,
    proposedPin: { version: selectedCandidate.version, imageDigest: selectedCandidate.imageDigest },
    provenanceVerification: { verified: selectedCandidate.provenance.verified, detail: `Candidate ${selectedCandidate.version} provenance verified with digest ${selectedCandidate.imageDigest}` },
    databaseStatus: { compatible: true, fresh: true },
    validationStatus: "VALIDATED",
    resolution: "UPGRADE_REQUIRED",
    gateEffect: "BLOCKING",
    auditReason: `Upgrade required and validated: transitioning from ${current.version} to verified candidate ${selectedCandidate.version}`,
  };
}
