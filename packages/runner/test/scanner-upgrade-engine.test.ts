import { describe, it, expect } from "vitest";
import {
  evaluateScannerUpgrade,
  compareToolVersions,
  SCANNER_UPGRADE_AUDIT_SCHEMA,
  type ScannerCandidateManifest,
  type ScannerCatalog,
  type ScannerUpgradeEvaluationContext,
} from "../src/scanner-upgrade-engine.js";

describe("Scanner Upgrade Engine (CDAS Scanner Upgrade Ruleset)", () => {
  const basePin: ScannerCandidateManifest = {
    toolId: "cdas.supply_chain.trivy",
    version: "v0.57.1",
    imageDigest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    provenance: {
      verified: true,
      signerOrIssuer: "aquasec/cosign",
      slsaLevel: 3,
    },
    supportedCapabilities: ["CVSS_V3", "VULNERABILITY_SCAN"],
    supportedManifestFormats: ["package-lock.json:v2", "package-lock.json:v3"],
    databaseSchemaVersion: 2,
    knownVulnerabilities: [],
    validationStatus: "VALIDATED",
  };

  const validCatalog: ScannerCatalog = {
    catalogVersion: "2026.10.19.1",
    verifiedAt: "2026-10-19T10:00:00Z",
    isCatalogValid: true,
    candidates: [
      {
        toolId: "cdas.supply_chain.trivy",
        version: "v0.76.0",
        imageDigest: "sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222",
        provenance: {
          verified: true,
          signerOrIssuer: "aquasec/cosign",
          slsaLevel: 3,
        },
        supportedCapabilities: ["CVSS_V3", "CVSS_V4", "VULNERABILITY_SCAN", "REACHABILITY_ANALYSIS"],
        supportedManifestFormats: ["package-lock.json:v2", "package-lock.json:v3", "pnpm-lock.yaml:v9"],
        databaseSchemaVersion: 2,
        knownVulnerabilities: [],
        validationStatus: "VALIDATED",
      },
    ],
  };

  const baseCtx: ScannerUpgradeEvaluationContext = {
    targetManifests: ["package-lock.json:v3"],
    requiredCapabilities: ["CVSS_V3"],
    databaseStatus: {
      isCompatible: true,
      isFresh: true,
      schemaVersion: 2,
    },
    artifactVerification: {
      digestMatches: true,
      signatureVerified: true,
    },
    toolchainVulnerabilities: [],
    policySeverityThreshold: "HIGH",
    systemTimestamp: "2026-10-19T12:00:00.000Z",
  };

  describe("Semver tool version comparison", () => {
    it("orders semantic versions correctly", () => {
      expect(compareToolVersions("v0.57.1", "v0.76.0")).toBeLessThan(0);
      expect(compareToolVersions("v0.76.0", "v0.57.1")).toBeGreaterThan(0);
      expect(compareToolVersions("v0.76.0", "v0.76.0")).toBe(0);
      expect(compareToolVersions("v1.0.0", "v0.9.99")).toBeGreaterThan(0);
      expect(compareToolVersions("0.76.0", "v0.76.0")).toBe(0);
    });
  });

  describe("Resolution Rule: RETAIN_PIN", () => {
    it("retains pinned version when all mandatory requirements are verified and no triggers trip", () => {
      const audit = evaluateScannerUpgrade(basePin, validCatalog, baseCtx);

      expect(audit.schema).toBe(SCANNER_UPGRADE_AUDIT_SCHEMA);
      expect(audit.resolution).toBe("RETAIN_PIN");
      expect(audit.gateEffect).toBe("NEUTRAL");
      expect(audit.currentPin.version).toBe("v0.57.1");
      expect(audit.proposedPin).toBeUndefined();
      expect(audit.triggers.every((t) => !t.tripped)).toBe(true);
      expect(audit.provenanceVerification.verified).toBe(true);
      expect(audit.databaseStatus.compatible).toBe(true);
      expect(audit.databaseStatus.fresh).toBe(true);
    });
  });

  describe("Trigger 1: BLOCKING_VULNERABILITY", () => {
    it("trips when pinned scanner has an unaccepted vulnerability meeting severity threshold", () => {
      const vulnPin: ScannerCandidateManifest = {
        ...basePin,
        knownVulnerabilities: [{ id: "CVE-2026-9999", severity: "CRITICAL" }],
      };

      const audit = evaluateScannerUpgrade(vulnPin, validCatalog, baseCtx);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      expect(audit.gateEffect).toBe("BLOCKING");
      expect(audit.proposedPin?.version).toBe("v0.76.0");
      const trig = audit.triggers.find((t) => t.trigger === "BLOCKING_VULNERABILITY");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("CVE-2026-9999");
    });

    it("trips when toolchain advisory verifier reports vulnerability for tool", () => {
      const ctxWithVuln: ScannerUpgradeEvaluationContext = {
        ...baseCtx,
        toolchainVulnerabilities: [
          {
            tool: "trivy",
            advisoryId: "GHSA-xxxx-yyyy",
            severity: "HIGH",
          },
        ],
      };

      const audit = evaluateScannerUpgrade(basePin, validCatalog, ctxWithVuln);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      const trig = audit.triggers.find((t) => t.trigger === "BLOCKING_VULNERABILITY");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("GHSA-xxxx-yyyy");
    });

    it("a MEDIUM threshold blocks MEDIUM and every higher severity, but not LOW", () => {
      const ctxMedium: ScannerUpgradeEvaluationContext = { ...baseCtx, policySeverityThreshold: "MEDIUM" };
      for (const severity of ["MEDIUM", "HIGH", "CRITICAL"]) {
        const audit = evaluateScannerUpgrade({ ...basePin, knownVulnerabilities: [{ id: "CVE-2026-7777", severity }] }, validCatalog, ctxMedium);
        expect(audit.triggers.find((t) => t.trigger === "BLOCKING_VULNERABILITY")?.tripped, severity).toBe(true);
      }
      const low = evaluateScannerUpgrade({ ...basePin, knownVulnerabilities: [{ id: "CVE-2026-7777", severity: "LOW" }] }, validCatalog, ctxMedium);
      expect(low.triggers.find((t) => t.trigger === "BLOCKING_VULNERABILITY")?.tripped).toBe(false);
      const viaVerifier = evaluateScannerUpgrade(basePin, validCatalog, { ...ctxMedium, toolchainVulnerabilities: [{ tool: "trivy", advisoryId: "GHSA-mmmm", severity: "MEDIUM" }] });
      expect(viaVerifier.triggers.find((t) => t.trigger === "BLOCKING_VULNERABILITY")?.tripped).toBe(true);
    });
  });

  describe("Trigger 2: CAPABILITY_GAP", () => {
    it("trips when scanner lacks a required standard such as CVSS v4", () => {
      const ctxWithCvss4: ScannerUpgradeEvaluationContext = {
        ...baseCtx,
        requiredCapabilities: ["CVSS_V3", "CVSS_V4"],
      };

      const audit = evaluateScannerUpgrade(basePin, validCatalog, ctxWithCvss4);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      expect(audit.gateEffect).toBe("BLOCKING");
      expect(audit.proposedPin?.version).toBe("v0.76.0");
      const trig = audit.triggers.find((t) => t.trigger === "CAPABILITY_GAP");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("CVSS_V4");
    });
  });

  describe("Trigger 3: MANIFEST_INCOMPATIBILITY", () => {
    it("trips when scanner cannot verifiably parse target manifest format", () => {
      const ctxWithPnpm: ScannerUpgradeEvaluationContext = {
        ...baseCtx,
        targetManifests: ["package-lock.json:v3", "pnpm-lock.yaml:v9"],
      };

      const audit = evaluateScannerUpgrade(basePin, validCatalog, ctxWithPnpm);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      expect(audit.proposedPin?.version).toBe("v0.76.0");
      const trig = audit.triggers.find((t) => t.trigger === "MANIFEST_INCOMPATIBILITY");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("pnpm-lock.yaml:v9");
    });
  });

  describe("Trigger 4: DATABASE_INCOMPATIBILITY", () => {
    it("trips when scanner database schema is incompatible", () => {
      const ctxWithIncompatDb: ScannerUpgradeEvaluationContext = {
        ...baseCtx,
        databaseStatus: {
          isCompatible: false,
          isFresh: true,
          schemaVersion: 1,
        },
      };

      const audit = evaluateScannerUpgrade(basePin, validCatalog, ctxWithIncompatDb);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      const trig = audit.triggers.find((t) => t.trigger === "DATABASE_INCOMPATIBILITY");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("incompatible");
    });

    it("trips when scanner database data is stale", () => {
      const ctxWithStaleDb: ScannerUpgradeEvaluationContext = {
        ...baseCtx,
        databaseStatus: {
          isCompatible: true,
          isFresh: false,
          schemaVersion: 2,
        },
      };

      const audit = evaluateScannerUpgrade(basePin, validCatalog, ctxWithStaleDb);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      const trig = audit.triggers.find((t) => t.trigger === "DATABASE_INCOMPATIBILITY");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("stale");
    });
  });

  describe("Trigger 5: SUPPLY_CHAIN_VERIFICATION_FAILURE", () => {
    it("trips when pinned artifact digest does not match declared digest", () => {
      const ctxMismatchedDigest: ScannerUpgradeEvaluationContext = {
        ...baseCtx,
        artifactVerification: {
          digestMatches: false,
          signatureVerified: true,
        },
      };

      const audit = evaluateScannerUpgrade(basePin, validCatalog, ctxMismatchedDigest);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      const trig = audit.triggers.find((t) => t.trigger === "SUPPLY_CHAIN_VERIFICATION_FAILURE");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("digestMatches=false");
    });

    it("trips when artifact signature / provenance is unverified", () => {
      const unverifiedPin: ScannerCandidateManifest = {
        ...basePin,
        provenance: {
          verified: false,
        },
      };

      const audit = evaluateScannerUpgrade(unverifiedPin, validCatalog, baseCtx);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      const trig = audit.triggers.find((t) => t.trigger === "SUPPLY_CHAIN_VERIFICATION_FAILURE");
      expect(trig?.tripped).toBe(true);
      expect(trig?.detail).toContain("provenanceVerified=false");
    });
  });

  describe("Resolution Rule: BLOCKED_CATALOG_UNVERIFIED", () => {
    it("blocks fail-closed when catalog validity is false", () => {
      const invalidCatalog: ScannerCatalog = {
        ...validCatalog,
        isCatalogValid: false,
      };

      const vulnPin: ScannerCandidateManifest = {
        ...basePin,
        knownVulnerabilities: [{ id: "CVE-2026-1111", severity: "CRITICAL" }],
      };

      const audit = evaluateScannerUpgrade(vulnPin, invalidCatalog, baseCtx);

      expect(audit.resolution).toBe("BLOCKED_CATALOG_UNVERIFIED");
      expect(audit.gateEffect).toBe("BLOCKING");
      expect(audit.proposedPin).toBeUndefined();
      expect(audit.auditReason).toContain("catalog identity or verification evidence is missing or invalid");
    });
  });

  describe("Resolution Rule: BLOCKED_NO_ACCEPTABLE_CANDIDATE", () => {
    it("blocks when a trigger trips but catalog has no candidates", () => {
      const emptyCatalog: ScannerCatalog = {
        ...validCatalog,
        candidates: [],
      };

      const vulnPin: ScannerCandidateManifest = {
        ...basePin,
        knownVulnerabilities: [{ id: "CVE-2026-1111", severity: "CRITICAL" }],
      };

      const audit = evaluateScannerUpgrade(vulnPin, emptyCatalog, baseCtx);

      expect(audit.resolution).toBe("BLOCKED_NO_ACCEPTABLE_CANDIDATE");
      expect(audit.gateEffect).toBe("BLOCKING");
      expect(audit.proposedPin).toBeUndefined();
      expect(audit.auditReason).toContain("No acceptable upgrade candidate found");
    });

    it("blocks when available candidate fails eligibility checks (e.g. also vulnerable)", () => {
      const catalogWithBadCandidate: ScannerCatalog = {
        ...validCatalog,
        candidates: [
          {
            toolId: "cdas.supply_chain.trivy",
            version: "v0.77.0",
            imageDigest: "sha256:3333333333333333333333333333333333333333333333333333333333333333",
            provenance: { verified: true },
            supportedCapabilities: ["CVSS_V3", "CVSS_V4"],
            supportedManifestFormats: ["package-lock.json:v3"],
            databaseSchemaVersion: 2,
            knownVulnerabilities: [{ id: "CVE-2026-8888", severity: "CRITICAL" }], // Also vulnerable!
            validationStatus: "VALIDATED",
          },
        ],
      };

      const vulnPin: ScannerCandidateManifest = {
        ...basePin,
        knownVulnerabilities: [{ id: "CVE-2026-1111", severity: "CRITICAL" }],
      };

      const audit = evaluateScannerUpgrade(vulnPin, catalogWithBadCandidate, baseCtx);

      expect(audit.resolution).toBe("BLOCKED_NO_ACCEPTABLE_CANDIDATE");
      expect(audit.gateEffect).toBe("BLOCKING");
    });

    it("blocks when candidate provenance is unverified", () => {
      const catalogWithUnverifiedProvenance: ScannerCatalog = {
        ...validCatalog,
        candidates: [
          {
            ...validCatalog.candidates[0]!,
            provenance: { verified: false },
          },
        ],
      };

      const vulnPin: ScannerCandidateManifest = {
        ...basePin,
        knownVulnerabilities: [{ id: "CVE-2026-1111", severity: "CRITICAL" }],
      };

      const audit = evaluateScannerUpgrade(vulnPin, catalogWithUnverifiedProvenance, baseCtx);

      expect(audit.resolution).toBe("BLOCKED_NO_ACCEPTABLE_CANDIDATE");
      expect(audit.gateEffect).toBe("BLOCKING");
    });
  });

  describe("Resolution Rule: UPGRADE_PENDING_VALIDATION", () => {
    it("resolves to UPGRADE_PENDING_VALIDATION when selected candidate has not completed integration tests", () => {
      const catalogPendingValidation: ScannerCatalog = {
        ...validCatalog,
        candidates: [
          {
            ...validCatalog.candidates[0]!,
            validationStatus: "PENDING_VALIDATION",
          },
        ],
      };

      const vulnPin: ScannerCandidateManifest = {
        ...basePin,
        knownVulnerabilities: [{ id: "CVE-2026-1111", severity: "CRITICAL" }],
      };

      const audit = evaluateScannerUpgrade(vulnPin, catalogPendingValidation, baseCtx);

      expect(audit.resolution).toBe("UPGRADE_PENDING_VALIDATION");
      expect(audit.gateEffect).toBe("BLOCKING");
      expect(audit.proposedPin?.version).toBe("v0.76.0");
      expect(audit.validationStatus).toBe("PENDING_VALIDATION");
    });
  });

  describe("Deterministic candidate selection (filter before version sort)", () => {
    it("never selects a higher version that is ineligible over an eligible lower version", () => {
      const catalogMultiple: ScannerCatalog = {
        ...validCatalog,
        candidates: [
          {
            toolId: "cdas.supply_chain.trivy",
            version: "v0.80.0", // Higher version, but missing required CVSS_V4
            imageDigest: "sha256:8080808080808080808080808080808080808080808080808080808080808080",
            provenance: { verified: true },
            supportedCapabilities: ["CVSS_V3"], // Lacks CVSS_V4
            supportedManifestFormats: ["package-lock.json:v3"],
            databaseSchemaVersion: 2,
            knownVulnerabilities: [],
            validationStatus: "VALIDATED",
          },
          {
            toolId: "cdas.supply_chain.trivy",
            version: "v0.76.0", // Lower than 0.80.0, but satisfies ALL requirements
            imageDigest: "sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222",
            provenance: { verified: true },
            supportedCapabilities: ["CVSS_V3", "CVSS_V4"],
            supportedManifestFormats: ["package-lock.json:v3"],
            databaseSchemaVersion: 2,
            knownVulnerabilities: [],
            validationStatus: "VALIDATED",
          },
        ],
      };

      const ctxWithCvss4: ScannerUpgradeEvaluationContext = {
        ...baseCtx,
        requiredCapabilities: ["CVSS_V3", "CVSS_V4"],
      };

      const audit = evaluateScannerUpgrade(basePin, catalogMultiple, ctxWithCvss4);

      expect(audit.resolution).toBe("UPGRADE_REQUIRED");
      expect(audit.proposedPin?.version).toBe("v0.76.0");
    });
  });
});
