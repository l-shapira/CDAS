import { describe, expect, it } from "vitest";
import { parseGitleaksOutput } from "../src/supply-gitleaks.js";
import { parseTrivyOutput } from "../src/supply-trivy.js";
import { parseOsvOutput } from "../src/supply-osv.js";
import { parseDepCheckOutput } from "../src/supply-depcheck.js";
import { parseScorecardOutput } from "../src/posture-scorecard.js";
import { parseZizmorOutput } from "../src/ci-zizmor.js";
import { parseNativeSupplyChainOutput } from "../src/native-supply-chain.js";
import { reconcileDependencyRecords, redactSecretValue } from "../src/stage11-dependency-record.js";
import { STAGE11_RULE_IDS } from "../src/stage11-vocab.js";

describe("CDAS Stage 11: Output Normalization and Evidence Preservation", () => {
  describe("Gitleaks Normalization & Secret Redaction", () => {
    it("cryptographically redacts secret values to [REDACTED:<hash>] and never leaks raw secret", () => {
      const rawSecret = "ghp_super_secret_production_token_123456789";
      const gitleaksJson = JSON.stringify([
        {
          Description: "GitHub Personal Access Token",
          StartLine: 12,
          EndLine: 12,
          StartColumn: 10,
          EndColumn: 50,
          Secret: rawSecret,
          File: "config/secrets.env",
          RuleID: "github-pat",
          Entropy: 4.25,
          Commit: "deadbeef0123456789abcdef",
        },
      ]);

      const { observations, findings, limitations } = parseGitleaksOutput(gitleaksJson);

      expect(findings.length).toBe(1);
      expect(observations.length).toBe(1);
      expect(limitations.length).toBe(0);

      const finding = findings[0]!;
      expect(finding.secret).not.toBe(rawSecret);
      expect(finding.secret).toMatch(/^\[REDACTED:[a-f0-9]{8}\]$/);
      expect(finding.fingerprint).toBe(redactSecretValue(rawSecret));

      // Invariant: Candidate alert != confirmed secret
      expect(finding.candidate).toBe(true);
      expect(finding.status).toBe("CANDIDATE_SECRET");

      // Verify raw secret does NOT appear anywhere in serialized observation or finding
      const serialized = JSON.stringify({ observations, findings });
      expect(serialized.includes(rawSecret)).toBe(false);
      expect(observations[0]?.message).toContain(finding.fingerprint);
    });
  });

  describe("Trivy Normalization", () => {
    it("normalizes vulnerabilities, misconfigurations, and licenses", () => {
      const trivyJson = JSON.stringify({
        Results: [
          {
            Target: "package-lock.json",
            Class: "lang-pkgs",
            Type: "npm",
            Vulnerabilities: [
              {
                VulnerabilityID: "CVE-2023-1234",
                PkgName: "lodash",
                InstalledVersion: "4.17.20",
                FixedVersion: "4.17.21",
                Severity: "HIGH",
                Title: "Prototype Pollution in lodash",
              },
            ],
          },
          {
            Target: "Dockerfile",
            Class: "config",
            Misconfigurations: [
              {
                ID: "DS002",
                Title: "Image user should not be 'root'",
                Severity: "MEDIUM",
                Resolution: "Add USER node to Dockerfile",
              },
            ],
          },
        ],
      });

      const { observations, records, misconfigs } = parseTrivyOutput(trivyJson);
      expect(records.length).toBe(1);
      expect(records[0]?.packageName).toBe("lodash");
      expect(records[0]?.vulnerabilities[0]?.id).toBe("CVE-2023-1234");
      expect(records[0]?.vulnerabilities[0]?.reachability).toBe("NOT_DEMONSTRATED");

      expect(misconfigs.length).toBe(1);
      expect(misconfigs[0]?.id).toBe("DS002");
      expect(observations.length).toBe(2);
    });

    it("normalizes Trivy Python targets into the PyPI ecosystem", () => {
      for (const target of ["requirements.txt", "Pipfile.lock", "poetry.lock", "uv.lock", "pylock.toml"]) {
        const report = JSON.stringify({ Results: [{ Target: target, Type: "python-pkg", Vulnerabilities: [{ VulnerabilityID: "PYSEC-1", PkgName: "demo", InstalledVersion: "1.0", Severity: "HIGH" }] }] });
        const parsed = parseTrivyOutput(report);
        expect(parsed.records[0]?.ecosystem).toBe("pypi");
        expect(parsed.records[0]?.packageName).toBe("demo");
      }
    });
  });

  describe("OSV-Scanner Reachability Separation", () => {
    it("strictly separates reachability from vulnerability presence (NOT_DEMONSTRATED != unreachable)", () => {
      const osvJson = JSON.stringify({
        results: [
          {
            package_source: { path: "Cargo.lock", type: "cargo" },
            packages: [
              {
                package: { name: "openssl", version: "0.10.38", ecosystem: "crates.io" },
                vulnerabilities: [
                  {
                    id: "GHSA-1234-abcd-5678",
                    summary: "Memory corruption in openssl",
                    database_specific: { severity: "CRITICAL" },
                  },
                ],
              },
            ],
          },
        ],
      });

      const { records, observations } = parseOsvOutput(osvJson);
      expect(records.length).toBe(1);
      const vuln = records[0]?.vulnerabilities[0];
      expect(vuln).toBeDefined();
      expect(vuln?.id).toBe("GHSA-1234-abcd-5678");

      // Invariant: Missing call-analysis proof is NOT_DEMONSTRATED, never assumed unreachable
      expect(vuln?.reachability).toBe("NOT_DEMONSTRATED");
      expect(vuln?.reachability).not.toBe("UNREACHABLE");
      expect(observations[0]?.message).toContain("[NOT_DEMONSTRATED]");
    });
  });

  describe("OWASP Dependency-Check & Cross-Tool Corroboration", () => {
    it("parses Dependency-Check dependencies and preserves corroboration records", () => {
      const depCheckJson = JSON.stringify({
        dependencies: [
          {
            fileName: "log4j-core-2.14.0.jar",
            filePath: "target/lib/log4j-core-2.14.0.jar",
            vulnerabilities: [
              {
                name: "CVE-2021-44228",
                cvssv3: { baseScore: 10.0, baseSeverity: "CRITICAL" },
                description: "Remote code execution in Log4j",
              },
            ],
          },
        ],
      });

      const { records, observations } = parseDepCheckOutput(depCheckJson);
      expect(records.length).toBe(1);
      expect(records[0]?.packageName).toBe("log4j-core-2.14.0.jar");
      expect(records[0]?.vulnerabilities[0]?.id).toBe("CVE-2021-44228");
      expect(observations.length).toBe(1);
    });

    it("reconcileDependencyRecords preserves conflicts across independent tools without silent preference", () => {
      // Source A (Trivy) reports Severity HIGH
      // Source B (OSV) reports Severity CRITICAL
      const recordA = {
        recordId: "npm:express:4.17.1",
        purl: "pkg:npm/express@4.17.1",
        ecosystem: "npm",
        packageName: "express",
        resolvedVersion: "4.17.1",
        sources: ["cdas.supply_chain.trivy"],
        vulnerabilities: [
          {
            id: "CVE-2022-24999",
            source: "cdas.supply_chain.trivy",
            severity: "HIGH",
            reachability: "NOT_DEMONSTRATED" as const,
          },
        ],
        conflicts: [],
      };

      const recordB = {
        recordId: "npm:express:4.17.1",
        purl: "pkg:npm/express@4.17.1",
        ecosystem: "npm",
        packageName: "express",
        resolvedVersion: "4.17.1",
        sources: ["cdas.supply_chain.osv_scanner"],
        vulnerabilities: [
          {
            id: "CVE-2022-24999",
            source: "cdas.supply_chain.osv_scanner",
            severity: "CRITICAL",
            reachability: "REACHABLE" as const,
          },
        ],
        conflicts: [],
      };

      const reconciled = reconcileDependencyRecords([recordA, recordB]);
      expect(reconciled.length).toBe(1);
      const unified = reconciled[0]!;

      // Both sources recorded
      expect(unified.sources).toContain("cdas.supply_chain.trivy");
      expect(unified.sources).toContain("cdas.supply_chain.osv_scanner");

      // Conflicts are preserved explicitly
      expect(unified.conflicts.length).toBeGreaterThan(0);
      expect(unified.conflicts.some((c) => c.includes("Conflicting severities"))).toBe(true);
      expect(unified.conflicts.some((c) => c.includes("Conflicting reachabilities"))).toBe(true);
    });
  });

  describe("OpenSSF Scorecard Normalization", () => {
    it("normalizes local security checks and marks low scores as errors or warnings", () => {
      const scorecardJson = JSON.stringify({
        score: 4.5,
        checks: [
          { name: "Branch-Protection", score: 0, reason: "No branch protection enabled" },
          { name: "Dependency-Update-Tool", score: 10, reason: "Dependabot is enabled" },
          { name: "Token-Permissions", score: 0, reason: "Workflows use default write-all tokens" },
        ],
      });

      const { observations, posture } = parseScorecardOutput(scorecardJson);
      expect(posture?.score).toBe(4.5);
      expect(posture?.checks.length).toBe(3);
      expect(observations.length).toBe(2); // Two failing checks (score 0)
      expect(observations.some((o) => o.rule === STAGE11_RULE_IDS.SCORECARD_BRANCH_PROTECTION)).toBe(true);
      expect(observations.some((o) => o.rule === STAGE11_RULE_IDS.SCORECARD_TOKEN_PERMISSIONS)).toBe(true);
    });
  });

  describe("zizmor GitHub Actions Security Normalization", () => {
    it("normalizes workflow injection, excessive permissions, and unpinned actions", () => {
      const zizmorJson = JSON.stringify([
        {
          rule: "workflow-injection",
          desc: "Code injection via untrusted github.event context",
          location: { path: ".github/workflows/deploy.yml", line: 42, column: 9 },
        },
        {
          rule: "excessive-permissions",
          desc: "Job has unneeded permissions",
          location: { path: ".github/workflows/ci.yml", line: 15, column: 5 },
        },
      ]);

      const { observations, alerts } = parseZizmorOutput(zizmorJson);
      expect(alerts.length).toBe(2);
      expect(observations.length).toBe(2);
      expect(observations[0]?.rule).toBe(STAGE11_RULE_IDS.ZIZMOR_WORKFLOW_INJECTION);
      expect(observations[0]?.severity).toBe("error");
      expect(observations[1]?.rule).toBe(STAGE11_RULE_IDS.ZIZMOR_EXCESSIVE_PERMISSIONS);
    });
  });

  describe("Native C/C++ Hardening and Supply Chain Posture", () => {
    it("analyzes compiler hardening flags and identifies missing stack-protector / PIE", () => {
      const nativeJson = JSON.stringify({
        dependencies: [
          { name: "zlib", version: "1.2.11", manager: "vcpkg" },
          { name: "sqlite3", manager: "vendored", source_path: "vendor/sqlite3" },
        ],
        hardening: {
          stack_protector: false,
          pie_fpie: true,
          relro: "partial",
          fortify_source: 0,
        },
        reproducible_build: {
          pinned_toolchains: true,
          path_normalization: false,
        },
      });

      const { observations, report } = parseNativeSupplyChainOutput(nativeJson);
      expect(report.dependencies.length).toBe(2);
      expect(report.hardening?.stack_protector).toBe(false);

      // Stack protector missing -> error
      expect(observations.some((o) => o.rule === STAGE11_RULE_IDS.NATIVE_MISSING_STACK_PROTECTOR)).toBe(true);
      // Partial RELRO -> warning
      expect(observations.some((o) => o.rule === STAGE11_RULE_IDS.NATIVE_MISSING_RELRO)).toBe(true);
      // Missing path normalization -> warning
      expect(observations.some((o) => o.rule === STAGE11_RULE_IDS.NATIVE_NON_REPRODUCIBLE)).toBe(true);
    });
  });
});
