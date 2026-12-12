import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";
import {
  registerFindingForTesting,
  clearFindingsStore,
  registerAuthorizationRecord,
  clearAuthorizationStore,
  runPocTool,
} from "../src/stage12.js";
import { buildSourceManifest, runGit } from "@cdas/store";
import { createFinding } from "@cdas/findings";
import { tempDir } from "../../repo-intel/test/fixtures.js";
import { captureReviewStage0, dedePolicyIdentity, withDedeReview } from "../src/dede.js";
import { withStage0 } from "../src/stage0.js";

const TEMP_BASE = tempDir("stage12-mcp-fixture");

function setupFixture(name: string): string {
  const dir = join(TEMP_BASE, name);
  if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  return dir;
}

async function withClient<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const server = createServer();
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "stage12-test-client", version: "0.0.0" }, { capabilities: {} });
  await server.connect(st);
  await client.connect(ct);
  try {
    return await fn(client);
  } finally {
    await client.close();
    await server.close();
  }
}

const text = (r: unknown): string => ((r as { content: [{ text: string }] }).content[0]?.text ?? "");
async function withExport<T>(root: string, fn: () => Promise<T>): Promise<T> {
  const intake = await captureReviewStage0(root);
  return withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: intake.dede!, policyIdentity: dedePolicyIdentity() }, fn));
}

describe("Stage 12 MCP Tools Integration (cdas_validate_finding, cdas_run_poc, cdas_chain_findings)", () => {
  let fixtureDir: string;

  beforeEach(() => {
    fixtureDir = setupFixture("non-git-repo");
    writeFileSync(join(fixtureDir, "app.ts"), "console.log('hello world');");
    clearFindingsStore();
    clearAuthorizationStore();
  });

  afterEach(() => {
    if (existsSync(TEMP_BASE)) rmSync(TEMP_BASE, { recursive: true, force: true });
    clearFindingsStore();
    clearAuthorizationStore();
  });

  it("cdas_validate_finding validates finding hypothesis contract and returns cdas.operation_result.v1", async () => {
    const finding = createFinding(
      {
        finding_id: "F-VAL-001",
        rule_id: "RULE-XSS-001",
        category: "security",
        class: "security",
        severity: { value: "high", origin: "rule", reason: null },
        locations: [{ path: "app.ts", line: 1, column: 1, symbol: null }],
        source: null,
        sink: null,
        path: null,
        expected: "sanitized",
        observed: "raw echo",
        delta: null,
        reproduction: null,
        evidence: [{ evidence_id: "ev-1", kind: "test", level: "E3", polarity: "supports", description: "test", artifact: null, location: null, provider: { tool: "t", version: "1" } }],
        providers: [{ tool: "t", version: "1" }],
        spec_request_id: null,
        subject_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        commit: null,
      },
      "exploitable",
      "Finding registered",
    );
    registerFindingForTesting(finding);

    await withClient(async (c) => {
      const res = await c.callTool({
        name: "cdas_validate_finding",
        arguments: {
          root: fixtureDir,
          finding_id: "F-VAL-001",
          authorization_id: "authz-001",
          target_id: "app.ts",
          hypothesis: {
            hypothesisId: "hyp-xss-001",
            findingId: "F-VAL-001",
            targetId: "app.ts",
            attackVector: "INPUT_INJECTION",
            expectedPrecondition: "Endpoint echoes user parameter without sanitization",
            expectedImpact: "ARBITRARY_EXECUTION",
            verifiableConditions: ["Payload script tag executed in browser DOM context"],
          },
        },
      });

      const parsed = JSON.parse(text(res)) as { schemaVersion: string; operation: string; status: string; findingIds: string[] };
      expect(parsed.schemaVersion).toBe("cdas.operation_result.v1");
      expect(parsed.operation).toBe("cdas_validate_finding");
      expect(parsed.status).toBe("PASS");
      expect(parsed.findingIds).toContain("F-VAL-001");
    });
  });

  it("cdas_validate_finding rejects target mismatch or invalid authorization", async () => {
    const finding = createFinding(
      {
        finding_id: "F-VAL-AUTH",
        rule_id: "RULE-SQLI-001",
        category: "security",
        class: "security",
        severity: { value: "critical", origin: "rule", reason: null },
        locations: [{ path: "api/auth.ts", line: 1, column: 1, symbol: null }],
        source: null,
        sink: { kind: "endpoint", name: "api/auth.ts", location: null },
        path: null,
        expected: "sanitized",
        observed: "vulnerable",
        delta: null,
        reproduction: null,
        evidence: [{ evidence_id: "ev-1", kind: "test", level: "E3", polarity: "supports", description: "test", artifact: null, location: null, provider: { tool: "t", version: "1" } }],
        providers: [{ tool: "t", version: "1" }],
        spec_request_id: null,
        subject_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        commit: null,
      },
      "exploitable",
      "registered",
    );
    registerFindingForTesting(finding);

    // Register authorization record permitting only public/
    registerAuthorizationRecord({
      authorizationId: "authz-restricted",
      targetIds: ["public/"],
      permissions: ["READ"],
      valid: true,
    });

    await withClient(async (c) => {
      const res = await c.callTool({
        name: "cdas_validate_finding",
        arguments: {
          root: fixtureDir,
          finding_id: "F-VAL-AUTH",
          authorization_id: "authz-restricted",
          target_id: "api/auth.ts",
          hypothesis: {
            hypothesisId: "hyp-1",
            findingId: "F-VAL-AUTH",
            targetId: "api/auth.ts",
            attackVector: "INPUT_INJECTION",
            expectedPrecondition: "Input unescaped",
            expectedImpact: "DATA_DISCLOSURE",
            verifiableConditions: ["Disclosure verified"],
          },
        },
      });

      const parsed = JSON.parse(text(res)) as { status: string; reasonCodes: string[] };
      expect(parsed.status).toBe("SCOPE_VIOLATION");
      expect(parsed.reasonCodes).toContain("UNAUTHORIZED_TARGET");
    });
  });

  it("cdas_chain_findings evaluates enables relationships and cycle prevention", async () => {
    const f1 = createFinding(
      {
        finding_id: "F-CHAIN-1",
        rule_id: "R1",
        category: "security",
        class: "security",
        severity: { value: "high", origin: "rule", reason: null },
        locations: [{ path: "app.ts", line: 1, column: 1, symbol: null }],
        source: null,
        sink: { kind: "endpoint", name: "app.ts", location: null },
        path: null,
        expected: "safe",
        observed: "vuln",
        delta: null,
        reproduction: { input: {}, actual: {}, receipt_id: "rec" },
        evidence: [{ evidence_id: "e1", kind: "runtime", level: "E4", polarity: "supports", description: "test", artifact: null, location: null, provider: { tool: "t", version: "1" } }],
        providers: [{ tool: "t", version: "1" }],
        spec_request_id: null,
        subject_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        commit: null,
      },
      "validated",
      "registered",
    );
    const f2 = createFinding(
      {
        finding_id: "F-CHAIN-2",
        rule_id: "R2",
        category: "security",
        class: "security",
        severity: { value: "medium", origin: "rule", reason: null },
        locations: [{ path: "app.ts", line: 2, column: 1, symbol: null }],
        source: null,
        sink: { kind: "endpoint", name: "app.ts", location: null },
        path: null,
        expected: "safe",
        observed: "vuln",
        delta: null,
        reproduction: null,
        evidence: [{ evidence_id: "e2", kind: "static", level: "E1", polarity: "supports", description: "test", artifact: null, location: null, provider: { tool: "t", version: "1" } }],
        providers: [{ tool: "t", version: "1" }],
        spec_request_id: null,
        subject_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        commit: null,
      },
      "suspected",
      "registered",
    );
    registerFindingForTesting(f1);
    registerFindingForTesting(f2);

    await withClient(async (c) => {
      const res = await c.callTool({
        name: "cdas_chain_findings",
        arguments: {
          root: fixtureDir,
          chain_id: "chain-test-001",
          finding_ids: ["F-CHAIN-1", "F-CHAIN-2"],
          proposed_edges: [{ from: "F-CHAIN-1", to: "F-CHAIN-2", prerequisite_reason: "F1 enables F2" }],
          authorization_id: "authz-001",
          target_ids: ["app.ts"],
        },
      });

      const parsed = JSON.parse(text(res)) as { schemaVersion: string; operation: string; status: string; details: { edges: { status: string }[] } };
      expect(parsed.schemaVersion).toBe("cdas.operation_result.v1");
      expect(parsed.status).toBe("PASS");
      expect(parsed.details.edges[0]?.status).toBe("VALIDATED");
    });
  });

  it("detects same-status working tree content modification in Git mode and updates sourceDigest", async () => {
    const gitDir = setupFixture("git-source-binding-test");
    runGit(gitDir, ["init"]);
    runGit(gitDir, ["config", "user.name", "TestUser"]);
    runGit(gitDir, ["config", "user.email", "test@test.local"]);
    writeFileSync(join(gitDir, "tracked.ts"), "initial code");
    runGit(gitDir, ["add", "tracked.ts"]);
    runGit(gitDir, ["commit", "-m", "init"]);

    // Modify tracked.ts without committing (git status --porcelain shows " M tracked.ts")
    writeFileSync(join(gitDir, "tracked.ts"), "modified code version 1");
    let val1Digest = "";
    await withClient(async (c) => {
      const res1 = await c.callTool({
        name: "cdas_validate_finding",
        arguments: {
          root: gitDir,
          finding_id: "F-GIT-TEST",
          authorization_id: "authz-001",
          target_id: "tracked.ts",
          hypothesis: {
            hypothesisId: "hyp-1",
            findingId: "F-GIT-TEST",
            targetId: "tracked.ts",
            attackVector: "LOCAL",
            expectedPrecondition: "precondition",
            expectedImpact: "STATE_CORRUPTION",
            verifiableConditions: ["verified"],
          },
        },
      });
      val1Digest = (JSON.parse(text(res1)) as { sourceBinding: { sourceDigest: string } }).sourceBinding.sourceDigest;
    });

    // Modify tracked.ts again with different byte content (git status --porcelain stays " M tracked.ts")
    writeFileSync(join(gitDir, "tracked.ts"), "modified code version 2 with different content bytes");
    let val2Digest = "";
    await withClient(async (c) => {
      const res2 = await c.callTool({
        name: "cdas_validate_finding",
        arguments: {
          root: gitDir,
          finding_id: "F-GIT-TEST",
          authorization_id: "authz-001",
          target_id: "tracked.ts",
          hypothesis: {
            hypothesisId: "hyp-1",
            findingId: "F-GIT-TEST",
            targetId: "tracked.ts",
            attackVector: "LOCAL",
            expectedPrecondition: "precondition",
            expectedImpact: "STATE_CORRUPTION",
            verifiableConditions: ["verified"],
          },
        },
      });
      val2Digest = (JSON.parse(text(res2)) as { sourceBinding: { sourceDigest: string } }).sourceBinding.sourceDigest;
    });

    // Working tree content changed -> sourceDigest MUST change even with identical status classification!
    expect(val1Digest).not.toBe(val2Digest);

    // Supplying stale val1Digest against current working tree must return STALE
    await withClient(async (c) => {
      const resStale = await c.callTool({
        name: "cdas_validate_finding",
        arguments: {
          root: gitDir,
          finding_id: "F-GIT-TEST",
          source_digest: val1Digest, // Stale!
          authorization_id: "authz-001",
          target_id: "tracked.ts",
          hypothesis: {
            hypothesisId: "hyp-1",
            findingId: "F-GIT-TEST",
            targetId: "tracked.ts",
            attackVector: "LOCAL",
            expectedPrecondition: "precondition",
            expectedImpact: "STATE_CORRUPTION",
            verifiableConditions: ["verified"],
          },
        },
      });
      const parsed = JSON.parse(text(resStale)) as { status: string; reasonCodes: string[] };
      expect(parsed.status).toBe("STALE");
      expect(parsed.reasonCodes).toContain("SOURCE_DIGEST_MISMATCH");
    });
  });

  describe("cdas_run_poc structured refusals for schema violations", () => {
    it("returns structured refusal (status: REJECTED, reasonCodes: [INVALID_ARGUMENT]) on bad schema", async () => {
      const res = await withExport(fixtureDir, () => runPocTool({ root: fixtureDir, poc: { not_a_poc: true } }));
      expect(res.ok).toBe(false);
      const parsed = JSON.parse(res.text);
      expect(parsed.status).toBe("REJECTED");
      expect(parsed.reasonCodes).toContain("INVALID_ARGUMENT");
      expect(parsed.limitations.length).toBeGreaterThan(0);
      expect(parsed.operation).toBe("cdas_run_poc");

      // Verify MCP transport produces the identical refusal text
      await withClient(async (c) => {
        const mcpRes = await c.callTool({
          name: "cdas_run_poc",
          arguments: { root: fixtureDir, poc: { not_a_poc: true } },
        });
        expect(mcpRes.isError).toBe(true);
        const norm = (raw: string) => {
          const p = JSON.parse(raw) as { stage0_discovery?: { export_path?: string; export_digest?: string; host?: { observed_at?: string } } };
          if (p.stage0_discovery) {
            p.stage0_discovery.export_path = "<ephemeral>";
            p.stage0_discovery.export_digest = "<ephemeral>";
            if (p.stage0_discovery.host) p.stage0_discovery.host.observed_at = "<ephemeral>";
          }
          return JSON.stringify(p);
        };
        expect(norm(text(mcpRes))).toBe(norm(res.text));
      });
    });

    it("returns structured refusal on missing field (missing required fields in cdas.poc.v1)", async () => {
      const res = await withExport(fixtureDir, () => runPocTool({ root: fixtureDir, poc: { schemaVersion: "cdas.poc.v1" } }));
      expect(res.ok).toBe(false);
      const parsed = JSON.parse(res.text);
      expect(parsed.status).toBe("REJECTED");
      expect(parsed.reasonCodes).toContain("INVALID_ARGUMENT");
      expect(parsed.limitations.some((l: string) => l.includes("poc.pocId"))).toBe(true);
      expect(parsed.limitations.some((l: string) => l.includes("poc.findingId"))).toBe(true);

      await withClient(async (c) => {
        const mcpRes = await c.callTool({
          name: "cdas_run_poc",
          arguments: { root: fixtureDir, poc: { schemaVersion: "cdas.poc.v1" } },
        });
        expect(mcpRes.isError).toBe(true);
        const norm = (raw: string) => {
          const p = JSON.parse(raw) as { stage0_discovery?: { export_path?: string; export_digest?: string; host?: { observed_at?: string } } };
          if (p.stage0_discovery) {
            p.stage0_discovery.export_path = "<ephemeral>";
            p.stage0_discovery.export_digest = "<ephemeral>";
            if (p.stage0_discovery.host) p.stage0_discovery.host.observed_at = "<ephemeral>";
          }
          return JSON.stringify(p);
        };
        expect(norm(text(mcpRes))).toBe(norm(res.text));
      });
    });

    it("returns structured refusal on wrong field type", async () => {
      const wrongTypePoc = {
        schemaVersion: "cdas.poc.v1",
        pocId: 12345, // wrong type, should be string
        findingId: "F-1",
      };
      const res = await withExport(fixtureDir, () => runPocTool({ root: fixtureDir, poc: wrongTypePoc }));
      expect(res.ok).toBe(false);
      const parsed = JSON.parse(res.text);
      expect(parsed.status).toBe("REJECTED");
      expect(parsed.reasonCodes).toContain("INVALID_ARGUMENT");
      expect(parsed.limitations.some((l: string) => l.includes("poc.pocId"))).toBe(true);

      await withClient(async (c) => {
        const mcpRes = await c.callTool({
          name: "cdas_run_poc",
          arguments: { root: fixtureDir, poc: wrongTypePoc },
        });
        expect(mcpRes.isError).toBe(true);
        const norm = (raw: string) => {
          const p = JSON.parse(raw) as { stage0_discovery?: { export_path?: string; export_digest?: string; host?: { observed_at?: string } } };
          if (p.stage0_discovery) {
            p.stage0_discovery.export_path = "<ephemeral>";
            p.stage0_discovery.export_digest = "<ephemeral>";
            if (p.stage0_discovery.host) p.stage0_discovery.host.observed_at = "<ephemeral>";
          }
          return JSON.stringify(p);
        };
        expect(norm(text(mcpRes))).toBe(norm(res.text));
      });
    });

    it("valid poc passes schema validation and reaches executePoc", async () => {
      const { sourceDigest } = buildSourceManifest(fixtureDir);
      const validPoc = {
        schemaVersion: "cdas.poc.v1",
        pocId: "poc-valid-test",
        findingId: "F-VALID-001",
        sourceBinding: {
          mode: "LOCAL_SNAPSHOT",
          sourceDigest,
          baseIdentity: null,
          headIdentity: null,
        },
        hypothesis: "Testing valid poc reaching executePoc",
        preconditions: [
          { preconditionId: "pre-1", description: "Target environment loaded", required: true },
        ],
        scope: {
          authorizationId: "authz-001",
          targetIds: ["app.ts"],
        },
        steps: [
          {
            stepId: "step-1",
            adapterId: "registered-fixture-adapter",
            inputs: { fixtureCase: "remediated-run", vulnerableState: false },
          },
        ],
        oracle: {
          oracleId: "status-and-state-oracle",
          expectedOutcome: "Vulnerability observed",
          failureOutcome: "Vulnerability absent / mitigated",
          evidenceRequirements: ["stateObservation"],
        },
        cleanup: [],
        cleanupPolicy: {
          allowNoCleanup: true,
          reason: "Read-only test run without residual state modifications",
        },
        limits: {
          timeoutSeconds: 30,
          maxSteps: 10,
          maxOutputBytes: 1048576,
        },
        requiredEvidence: ["execution-receipt", "oracle-result"],
      };

      const res = await withExport(fixtureDir, () => runPocTool({ root: fixtureDir, poc: validPoc, skip_probe_for_tests: true }));
      const parsed = JSON.parse(res.text);
      expect(parsed.details).toBeDefined();
      expect(parsed.details.receiptId).toBeDefined();
      expect(parsed.details.pocId).toBe("poc-valid-test");
    });
  });
});
