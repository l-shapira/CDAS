import { describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";
import { StatusSchema } from "@cdas/core";

function tempDir(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), `cdas-test-${prefix}-`));
  return d;
}

function write(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, content, "utf8");
  }
}

async function withClient<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const server = createServer();
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "0.0.0" }, { capabilities: {} });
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

// Present but refused (asks for a network): since 2026-10-31 a MISSING .cdas/sandbox.json falls back to the CDAS default sandbox and runs.
const UNUSABLE_SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1", network: "bridge" });

async function submitted(root: string, client?: Client): Promise<string> {
  const run = async (c: Client) => {
    const rep = JSON.parse(text(await c.callTool({ name: "cdas_submission_report", arguments: { root } }))) as { submission_id: string; report_digest: string };
    const ack = await c.callTool({ name: "cdas_acknowledge_submission", arguments: { submission_id: rep.submission_id, report_digest: rep.report_digest } });
    if ((ack as { isError?: boolean }).isError) throw new Error(text(ack));
    return rep.submission_id;
  };
  return client ? run(client) : withClient(run);
}

const CRASH_AND_CORRUPTION_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: {
    start: ["node", "server.js"],
    port: 3888,
    ready_path: "/healthz",
    startup_timeout_ms: 2000,
    request_timeout_ms: 1500,
  },
  principals: {
    user: { kind: "user", headers: { authorization: "Bearer usr-tok" } },
    admin: { kind: "admin", headers: { authorization: "Bearer adm-tok" } },
  },
  requests: [
    {
      id: "transfer",
      method: "POST",
      path: "/transfer",
      principal: "user",
      effect: "write",
      body: { amount: 100, recipient: "alice" },
      fields: [
        { pointer: "/amount", in: "body", type: "integer", min: 1, max: 10000 },
      ],
      expect_status: [200],
      dependency: { id: "ledger", degraded_status: [503] },
    },
    {
      id: "balance",
      method: "GET",
      path: "/balance",
      principal: "user",
      effect: "read",
      expect_status: [200],
    },
  ],
  dependencies: [
    { id: "ledger", env: "LEDGER_URL", port: 3889, corruption: true },
  ],
  state_probes: [
    { id: "bal_probe", request: "balance" },
  ],
  crash: {
    durable_probes: [
      { id: "dp1", setup: ["transfer"], probes: ["bal_probe"] },
    ],
    atomic_requests: [
      { id: "ar1", request: "transfer", probes: ["bal_probe"] },
    ],
  },
  corruption: {
    persisted_state: [
      { id: "ps1", files: ["state.json"], setup: ["transfer"], probes: ["bal_probe"] },
    ],
    startup_files: [
      { id: "sf1", path: "config.json", critical: true },
    ],
  },
};

describe("Stage 9d Step 8: cdas_test_crash MCP tool", () => {
  it("registers cdas_test_crash in tool list and status schema", async () => {
    await withClient(async (c) => {
      const tools = await c.listTools();
      const crashTool = tools.tools.find((t) => t.name === "cdas_test_crash");
      expect(crashTool).toBeDefined();
      expect(crashTool?.description).toContain("Stage 9d Step 8");
      expect(crashTool?.description).toContain("family CRASH with baselines");
      expect(crashTool?.description).toContain("CRASH-001..011");
      expect(crashTool?.description).toContain("CRASH-012..018");

      // Verify strict inputs contract: only root, deny, request_ids, submission_id
      const schema = crashTool?.inputSchema as { properties: Record<string, unknown>; required?: string[] };
      expect(Object.keys(schema.properties).sort()).toEqual(["deny", "request_ids", "root", "submission_id"]);
      expect(schema.required).toEqual(expect.arrayContaining(["root", "submission_id"]));

      // Verify no decision or gate authority parameters
      expect(Object.keys(schema.properties).some((p) => /gate|decision|verdict|approve|reviewer/i.test(p))).toBe(false);

      const statusRaw = text(await c.callTool({ name: "cdas_get_status", arguments: {} }));
      const status = StatusSchema.parse(JSON.parse(statusRaw));
      expect(status.tools).toContain("cdas_test_crash");
    });
  });

  it("validates input strictly and rejects non-absolute root", async () => {
    await withClient(async (c) => {
      const res = await c.callTool({
        name: "cdas_test_crash",
        arguments: { root: "relative/path", submission_id: "S-000001" },
      });
      expect(text(res)).toContain("INVALID_ARGUMENT: root must be an absolute path");
    });
  });

  it("fails closed with a refused .cdas/sandbox.json (CONTAINMENT_UNAVAILABLE)", async () => {
    const root = tempDir("crash-mcp-no-sandbox");
    write(root, {
      "server.js": "throw new Error('must never run');\n", ".cdas/sandbox.json": UNUSABLE_SANDBOX,
      ".cdas/adversary.json": JSON.stringify(CRASH_AND_CORRUPTION_CONFIG),
    });

    await withClient(async (c) => {
      const sid = await submitted(root, c);
      const res = await c.callTool({
        name: "cdas_test_crash",
        arguments: { root, submission_id: sid },
      });
      const out = JSON.parse(text(res)) as {
        status: string;
        containment: string;
        admissible: boolean;
        reasons: string[];
        cases: { case_id: string; verdict: string }[];
      };
      expect(out.status).toBe("NOT_PERFORMED");
      expect(out.containment).toBe("NOT_EXECUTED");
      expect(out.admissible).toBe(false);
      expect(out.reasons[0]).toContain("CONTAINMENT_UNAVAILABLE");
      expect(out.cases.length).toBeGreaterThan(0);
      expect(out.cases.every((x) => x.verdict === "NOT_PERFORMED")).toBe(true);
    });
  });

  it("requires valid acknowledged submission and rejects changed tree", async () => {
    const root = tempDir("crash-mcp-intake");
    write(root, {
      "server.js": "throw new Error('must never run');\n",
      ".cdas/adversary.json": JSON.stringify(CRASH_AND_CORRUPTION_CONFIG),
    });

    await withClient(async (c) => {
      // 1. Unacknowledged submission
      const rep = JSON.parse(text(await c.callTool({ name: "cdas_submission_report", arguments: { root } }))) as { submission_id: string; report_digest: string };
      const unack = await c.callTool({
        name: "cdas_test_crash",
        arguments: { root, submission_id: rep.submission_id },
      });
      expect(text(unack)).toMatch(/^NOT_ACKNOWLEDGED: /);

      // 2. Acknowledge
      await c.callTool({ name: "cdas_acknowledge_submission", arguments: { submission_id: rep.submission_id, report_digest: rep.report_digest } });
      const sid = rep.submission_id;

      // 3. Modifying a file after acknowledgment invalidates it
      writeFileSync(join(root, "server.js"), "// modified\n");
      const changed = await c.callTool({
        name: "cdas_test_crash",
        arguments: { root, submission_id: sid },
      });
      expect(text(changed)).toMatch(/^(SUBMISSION_CHANGED|SUBMISSION_INVALIDATED): /);
    });
  });

  it("executes CRASH-001..018 while strictly excluding D5/D6 corruption and D7 config failsafe", async () => {
    const root = tempDir("crash-mcp-isolation");
    write(root, {
      "server.js": "throw new Error('must never run');\n",
      ".cdas/adversary.json": JSON.stringify(CRASH_AND_CORRUPTION_CONFIG),
    });

    await withClient(async (c) => {
      const sid = await submitted(root, c);
      const res = await c.callTool({
        name: "cdas_test_crash",
        arguments: { root, submission_id: sid },
      });
      const out = JSON.parse(text(res)) as {
        status: string;
        cases: { case_id: string; strategy_id: string; family: string }[];
        skipped_mutations: { family: string; reason: string }[];
        config_failsafe: unknown;
        recovery_coverage: { properties: { property: string; status: string }[] } | null;
      };

      // 1. Only CRASH and BASELINE cases are generated
      const families = new Set(out.cases.map((cs) => cs.family));
      expect([...families].sort()).toEqual(["BASELINE", "CRASH"]);

      // 2. CRASH-001..011 generated (prototype pollution, out of range numerals)
      const protoCases = out.cases.filter((cs) => cs.strategy_id === "ADV-CRASH-PROTO");
      const numCases = out.cases.filter((cs) => cs.strategy_id === "ADV-CRASH-NUMERIC");
      expect(protoCases.length).toBeGreaterThan(0);
      expect(numCases.length).toBeGreaterThan(0);

      // 3. CRASH-012..018 restart-replay cases generated
      const durableCases = out.cases.filter((cs) => cs.strategy_id === "ADV-CRASH-DURABLE");
      const atomicCases = out.cases.filter((cs) => cs.strategy_id === "ADV-CRASH-ATOMIC");
      expect(durableCases.length).toBeGreaterThan(0);
      expect(atomicCases.length).toBeGreaterThan(0);

      // 4. D5 persisted-state corruption is EXCLUDED
      const corruptStateCases = out.cases.filter((cs) => cs.strategy_id === "ADV-CORRUPT-STATE");
      expect(corruptStateCases).toHaveLength(0);

      // 5. D6 dependency response corruption is EXCLUDED
      const corruptDepCases = out.cases.filter((cs) => cs.strategy_id === "ADV-DEPENDENCY-CORRUPTION");
      expect(corruptDepCases).toHaveLength(0);

      // 6. D7 config failsafe record is EXCLUDED
      expect(out.config_failsafe).toBeNull();

      // 7. Deferred high-load generators are explicitly skipped
      const deferredSkips = out.skipped_mutations.filter((s) => s.reason.includes("DEFERRED"));
      expect(deferredSkips.length).toBeGreaterThan(0);

      // 8. Recovery coverage excludes PERSISTED_STATE_CORRUPTION_RESILIENCE
      if (out.recovery_coverage) {
        const propNames = out.recovery_coverage.properties.map((p) => p.property);
        expect(propNames).not.toContain("PERSISTED_STATE_CORRUPTION_RESILIENCE");
      }
    });
  });
});
