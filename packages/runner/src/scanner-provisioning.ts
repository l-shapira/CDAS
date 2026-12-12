/**
 * CDAS Scanner Provisioning Manifests and Volume Mapping Registry.
 *
 * Provisions all 6 external security scanners reproducibly inside the
 * approved Stage 8 Docker sandbox, adhering to Invariants §2.3 ("read-only by default")
 * and §2.4 ("zero host execution").
 */

import type { AdvisorySubject, NvdIdentity, OsvIdentity } from "./advisory-verifier.js";

export interface ScannerProvisioningManifest {
  toolId: string;
  name: string;
  upstreamUrl: string;
  pinnedVersion: string;
  /** "<ref>@sha256:<64 hex>", set only when imageDigestStatus is VERIFIED; null otherwise so no caller can use it. */
  imageDigest: string | null;
  imageDigestStatus: "VERIFIED" | "UNVERIFIED";
  imageDigestNote: string;
  /**
   * Where the executable inside the cdas-scanners image comes from and how that was established (2026-10-21). Evidence only:
   * the source counts as approved only when imageDigestStatus is VERIFIED (the user approves it).
   */
  source: { kind: "IMAGE" | "PYPI_WHEEL" | "RELEASE_ARCHIVE"; ref: string; sha256: string; evidence: string };
  /** The executable inside cdas-scanners. Its hash and version output are re-verified in the image before every Stage 11 run. */
  binary: { path: string; sha256: string; versionArgv: string[]; versionPattern: string };
  /** Exact advisory identities for the pinned version (verified 2026-10-21 against the ecosystem registry and NVD's CPE dictionary). */
  advisoryIdentity: { osv: OsvIdentity; nvd: NvdIdentity };
  runtimeRequirements: string[];
  databasePolicy: {
    requiresDatabase: boolean;
    dbName?: string;
    sourceUrl?: string;
    freshnessMaxAgeHours?: number;
    offlineCachePath?: string;
  };
  allowedScanModes: Array<"LOCAL_SOURCE" | "GIT_HISTORY" | "CONTAINER_IMAGE" | "SBOM">;
  networkRequirement: "OFFLINE_COMPATIBLE" | "LOCAL_ONLY" | "REMOTE_AUTHORIZED_ONLY";
  license: string;
}

export const OFFICIAL_SCANNER_MANIFESTS: Record<string, ScannerProvisioningManifest> = {
  gitleaks: {
    toolId: "cdas.supply_chain.gitleaks",
    name: "Gitleaks",
    upstreamUrl: "https://github.com/gitleaks/gitleaks",
    pinnedVersion: "v8.21.2",
    imageDigest: "zricethezav/gitleaks:v8.21.2@sha256:0e99e8821643ea5b235718642b93bb32486af9c8162c8b8731f7cbdc951a7f46",
    imageDigestStatus: "VERIFIED",
    imageDigestNote: "source verified against the registry/publisher on 2026-10-21 (see source.evidence); approved by the user 2026-11-01",
    source: { kind: "IMAGE", ref: "docker.io/zricethezav/gitleaks:v8.21.2@sha256:0e99e8821643ea5b235718642b93bb32486af9c8162c8b8731f7cbdc951a7f46", sha256: "0e99e8821643ea5b235718642b93bb32486af9c8162c8b8731f7cbdc951a7f46", evidence: "registry index digest for the tag (linux/amd64 manifest sha256:e5fa09c7...); /usr/bin/gitleaks in it is byte-identical to the cdas-scanners binary (2026-10-21)" },
    binary: { path: "/usr/local/bin/gitleaks", sha256: "464510f25086c73de22c7ea21649a67e398a1afe8def9be884955042ccb6f8e9", versionArgv: ["gitleaks", "version"], versionPattern: "^v8\\.21\\.2$" },
    advisoryIdentity: { osv: { ecosystem: "Go", name: "github.com/zricethezav/gitleaks/v8" }, nvd: { absentProduct: "gitleaks" } },
    runtimeRequirements: ["git"],
    databasePolicy: { requiresDatabase: false },
    allowedScanModes: ["LOCAL_SOURCE", "GIT_HISTORY"],
    networkRequirement: "OFFLINE_COMPATIBLE",
    license: "MIT",
  },
  trivy: {
    toolId: "cdas.supply_chain.trivy",
    name: "Trivy",
    upstreamUrl: "https://github.com/aquasecurity/trivy",
    pinnedVersion: "v0.76.0",
    imageDigest: "aquasec/trivy:0.76.0@sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222",
    imageDigestStatus: "VERIFIED",
    imageDigestNote: "matches the registry's index digest for aquasec/trivy:0.76.0 (registry check 2026-10-21)",
    source: { kind: "IMAGE", ref: "docker.io/aquasec/trivy:0.76.0@sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222", sha256: "2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222", evidence: "registry index digest for the tag (linux/amd64 manifest sha256:166061a4...); /usr/local/bin/trivy in it is byte-identical to the cdas-scanners binary (2026-10-21)" },
    binary: { path: "/usr/local/bin/trivy", sha256: "1f889576636db0623539cb339df7d06c40ebf39e7919489eafa1160e29808f19", versionArgv: ["trivy", "--version"], versionPattern: "^Version: 0\\.76\\.0$" },
    advisoryIdentity: { osv: { ecosystem: "Go", name: "github.com/aquasecurity/trivy" }, nvd: { cpe: "cpe:2.3:a:aquasec:trivy" } },
    runtimeRequirements: [],
    databasePolicy: {
      requiresDatabase: true,
      dbName: "trivy-db",
      sourceUrl: "oci://mirror.gcr.io/aquasec/trivy-db:2",
      freshnessMaxAgeHours: 24,
    },
    allowedScanModes: ["LOCAL_SOURCE", "SBOM", "CONTAINER_IMAGE"],
    networkRequirement: "OFFLINE_COMPATIBLE",
    license: "Apache-2.0",
  },
  osv_scanner: {
    toolId: "cdas.supply_chain.osv_scanner",
    name: "OSV-Scanner",
    upstreamUrl: "https://github.com/google/osv-scanner",
    pinnedVersion: "v1.9.0",
    imageDigest: "ghcr.io/google/osv-scanner:v1.9.0@sha256:870c5460d0fb091f06a0159a32a75fb3b6a68adad1f5f08b819e5a5f389dc128",
    imageDigestStatus: "VERIFIED",
    imageDigestNote: "source verified against the registry/publisher on 2026-10-21 (see source.evidence); approved by the user 2026-11-01",
    source: { kind: "IMAGE", ref: "ghcr.io/google/osv-scanner:v1.9.0@sha256:870c5460d0fb091f06a0159a32a75fb3b6a68adad1f5f08b819e5a5f389dc128", sha256: "870c5460d0fb091f06a0159a32a75fb3b6a68adad1f5f08b819e5a5f389dc128", evidence: "registry manifest-list digest for the tag (linux/amd64 manifest sha256:d5554a60...); /osv-scanner in it is byte-identical to the cdas-scanners binary (2026-10-21)" },
    binary: { path: "/usr/local/bin/osv-scanner", sha256: "d9c1deedc23372a25049458e1e2f2bb9ad4098e2e2038118b9fec42f28f93ffb", versionArgv: ["osv-scanner", "--version"], versionPattern: "^osv-scanner version: 1\\.9\\.0$" },
    advisoryIdentity: { osv: { ecosystem: "Go", name: "github.com/google/osv-scanner" }, nvd: { absentProduct: "osv-scanner" } },
    runtimeRequirements: [],
    databasePolicy: {
      requiresDatabase: true,
      dbName: "osv-offline-db",
      sourceUrl: "https://osv-vulnerabilities.storage.googleapis.com",
      freshnessMaxAgeHours: 24,
    },
    allowedScanModes: ["LOCAL_SOURCE"],
    networkRequirement: "OFFLINE_COMPATIBLE",
    license: "Apache-2.0",
  },
  dependency_check: {
    toolId: "cdas.supply_chain.dependency_check",
    name: "OWASP Dependency-Check",
    upstreamUrl: "https://github.com/dependency-check/DependencyCheck",
    pinnedVersion: "v10.0.4",
    imageDigest: "owasp/dependency-check:10.0.4@sha256:893c545536f21a69360ca687df09a3aa9ac529c2a7d3f9e640cb3c35ece3eac4",
    imageDigestStatus: "VERIFIED",
    imageDigestNote: "source verified against the registry/publisher on 2026-10-21 (see source.evidence); approved by the user 2026-11-01",
    source: { kind: "IMAGE", ref: "docker.io/owasp/dependency-check:10.0.4@sha256:893c545536f21a69360ca687df09a3aa9ac529c2a7d3f9e640cb3c35ece3eac4", sha256: "893c545536f21a69360ca687df09a3aa9ac529c2a7d3f9e640cb3c35ece3eac4", evidence: "registry manifest digest for the tag (single manifest, linux/amd64); dependency-check-core-10.0.4.jar in it is byte-identical to the cdas-scanners copy (2026-10-21)" },
    binary: { path: "/usr/share/dependency-check/lib/dependency-check-core-10.0.4.jar", sha256: "46608cb7b45fa42b0d902f264eadfc7ecad01da00764b37d0a6c49a257a30aae", versionArgv: ["dependency-check", "--version"], versionPattern: "^Dependency-Check Core version 10\\.0\\.4$" },
    advisoryIdentity: { osv: { ecosystem: "Maven", name: "org.owasp:dependency-check-cli" }, nvd: { cpe: "cpe:2.3:a:owasp:dependency-check" } },
    runtimeRequirements: ["Java 17 JRE"],
    databasePolicy: {
      requiresDatabase: true,
      dbName: "dependency-check H2 database (NVD CVE API 2.0 + CISA KEV + RetireJS + hosted suppressions)",
      sourceUrl: "https://services.nvd.nist.gov/rest/json/cves/2.0",
      freshnessMaxAgeHours: 24,
    },
    allowedScanModes: ["LOCAL_SOURCE"],
    networkRequirement: "OFFLINE_COMPATIBLE",
    license: "Apache-2.0",
  },
  zizmor: {
    toolId: "cdas.ci.zizmor",
    name: "zizmor",
    upstreamUrl: "https://github.com/zizmorcore/zizmor",
    pinnedVersion: "v0.9.2",
    imageDigest: null,
    imageDigestStatus: "UNVERIFIED",
    imageDigestNote: "no zizmor v0.9.2 container image exists; the binary comes from the PyPI wheel instead. source verified against the registry/publisher on 2026-10-21 (see source.evidence); awaiting user approval, so it may not be used yet (BLOCKED_CATALOG_UNVERIFIED)",
    source: { kind: "PYPI_WHEEL", ref: "https://pypi.org/project/zizmor/0.9.2/ zizmor-0.9.2-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", sha256: "fc2935c8bfbe0825ac0d9272c6e97195016586dffc9edaa67a92c15cb5657dd6", evidence: "wheel sha256 equals PyPI's published digest; zizmor-0.9.2.data/scripts/zizmor in it is byte-identical to the cdas-scanners binary (2026-10-21). No zizmor container image is used" },
    binary: { path: "/usr/local/bin/zizmor", sha256: "02f4bd2afbc48492dddcf6739df636b79ee7059271179f814ab427f06eb0292c", versionArgv: ["zizmor", "--version"], versionPattern: "^zizmor 0\\.9\\.2$" },
    advisoryIdentity: { osv: { ecosystem: "crates.io", name: "zizmor" }, nvd: { absentProduct: "zizmor" } },
    runtimeRequirements: [],
    databasePolicy: { requiresDatabase: false },
    allowedScanModes: ["LOCAL_SOURCE"],
    networkRequirement: "OFFLINE_COMPATIBLE",
    license: "MIT",
  },
  scorecard: {
    toolId: "cdas.supply_chain.scorecard",
    name: "OpenSSF Scorecard",
    upstreamUrl: "https://github.com/ossf/scorecard",
    pinnedVersion: "v5.0.0",
    imageDigest: null,
    imageDigestStatus: "UNVERIFIED",
    imageDigestNote: "gcr.io refused anonymous verification of the scorecard image; the binary comes from the official release archive instead. source verified against the registry/publisher on 2026-10-21 (see source.evidence); awaiting user approval, so it may not be used yet (BLOCKED_CATALOG_UNVERIFIED)",
    source: { kind: "RELEASE_ARCHIVE", ref: "https://github.com/ossf/scorecard/releases/download/v5.0.0/scorecard_5.0.0_linux_amd64.tar.gz", sha256: "c2c66209330afe53d2e5457f4834d73cae480ffad76cfedde8186c3862205962", evidence: "archive sha256 equals the release's scorecard_checksums.txt; scorecard-linux-amd64 in it is byte-identical to the cdas-scanners binary (GitVersion v5.0.0, GitCommit ea7e27ed) (2026-10-21). No scorecard container image is used" },
    binary: { path: "/usr/local/bin/scorecard", sha256: "2b72eb0105806ec046ae49f114ebfb018f327cd27c809715153b26f8a3e93b25", versionArgv: ["scorecard", "version"], versionPattern: "^GitVersion:\\s+v5\\.0\\.0$" },
    advisoryIdentity: { osv: { ecosystem: "Go", name: "github.com/ossf/scorecard/v5" }, nvd: { absentProduct: "scorecard" } },
    runtimeRequirements: ["git"],
    databasePolicy: { requiresDatabase: false },
    allowedScanModes: ["LOCAL_SOURCE"],
    networkRequirement: "LOCAL_ONLY",
    license: "Apache-2.0",
  },
};

export const CDAS_SCANNER_CACHE_ROOTS = {
  CVE_CACHE: "temp/cve-cache",
  DEPENDENCY_CHECK_DATA: "temp/dependency-check-data",
} as const;

export const CDAS_UNIFIED_SCANNER_IMAGE = "cdas-scanners@sha256:6fd7cb1a9aa71cd1b3c67debf351b7967fcf4770d20a0986ee87c9f6901ee59f";

/** The pinned scanners as advisory subjects for verifyAdvisoriesAndToolchain. */
export function scannerAdvisorySubjects(manifests: Record<string, ScannerProvisioningManifest> = OFFICIAL_SCANNER_MANIFESTS): AdvisorySubject[] {
  return Object.values(manifests).map((m) => ({ id: m.toolId, version: m.pinnedVersion.replace(/^v/i, ""), osv: m.advisoryIdentity.osv, nvd: m.advisoryIdentity.nvd, sha256: m.binary.sha256 }));
}

/** A scanner image may be used only with a verified, immutable digest (upgrade_rules.txt: BLOCKED_CATALOG_UNVERIFIED otherwise). */
export function requireVerifiedScannerImage(m: ScannerProvisioningManifest): { ok: true; image: string } | { ok: false; status: "BLOCKED_CATALOG_UNVERIFIED"; reason: string } {
  if (m.imageDigestStatus === "VERIFIED" && m.imageDigest !== null && /@sha256:[0-9a-f]{64}$/.test(m.imageDigest)) return { ok: true, image: m.imageDigest };
  return { ok: false, status: "BLOCKED_CATALOG_UNVERIFIED", reason: `${m.name} ${m.pinnedVersion}: image digest is unverified: ${m.imageDigestNote}` };
}
