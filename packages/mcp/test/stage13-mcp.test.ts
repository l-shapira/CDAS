import { describe, expect, it } from "vitest";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";
import { getStatus, TOOL_NAMES, STAGE } from "../src/status.js";
import { evaluateDesignTool } from "../src/stage13.js";
import { repoOf, tempDir } from "../../repo-intel/test/fixtures.js";

async function withClient<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const server = createServer();
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "stage13-test-client", version: "0.0.0" }, { capabilities: {} });
  await server.connect(st);
  await client.connect(ct);
  try {
    return await fn(client);
  } finally {
    await client.close();
  }
}

describe("Stage 13 MCP Tool cdas_evaluate_design", () => {
  it("status reports Stage 14 and 41 registered tools (incl. cdas_stage0_preflight and cdas_supply_chain_review)", () => {
    const status = getStatus();
    expect(status.stage).toBe(14);
    expect(STAGE).toBe(14);
    expect(status.tools).toContain("cdas_evaluate_design");
    expect(TOOL_NAMES).toContain("cdas_evaluate_design");
    expect(status.tools.length).toBe(41);
  });

  it("fails closed on non-absolute or nonexistent root", async () => {
    const nonAbs = await evaluateDesignTool({ root: "relative/path" });
    expect(nonAbs.ok).toBe(false);
    expect(nonAbs.text).toContain("INVALID_ARGUMENT: root must be an absolute path");

    const nonExistentAbsoluteRoot = join(process.env.CDAS_TEST_TEMP_ROOT!, "does-not-exist-fixture-path");
    const nonExist = await evaluateDesignTool({ root: nonExistentAbsoluteRoot });
    expect(nonExist.ok).toBe(false);
    expect(nonExist.text).toContain(`INVALID_ARGUMENT: root '${nonExistentAbsoluteRoot}' does not exist`);
  });

  it("evaluates design through registered MCP server tool in LOCAL_SNAPSHOT mode", async () => {
    const snapDir = tempDir("local-snap");
    writeFileSync(join(snapDir, "index.ts"), "export const x = 1;\n");
    try {
      await withClient(async (client) => {
        const res = await client.callTool({
          name: "cdas_evaluate_design",
          arguments: {
            root: snapDir,
          },
        });

        expect(res.isError).toBeFalsy();
        const content = res.content as Array<{ type: string; text: string }>;
        expect(content[0]?.text).toBeDefined();

        const parsed = JSON.parse(content[0]!.text);
        expect(parsed.schemaVersion).toBe("cdas.operation_result.v1");
        expect(parsed.operation).toBe("cdas_evaluate_design");
        expect(parsed.sourceBinding.mode).toBe("LOCAL_SNAPSHOT");
        // Without requirements, clean snapshot passes via verified Stage 0 DEDE spec.
        expect(parsed.status).toBe("PASS");
        expect(parsed.details.releaseAuthorization).toBe("BLOCKED_PENDING_STAGE_14");
      });
    } finally {
      rmSync(snapDir, { recursive: true, force: true });
    }
  });

  it("evaluates Git repository in GIT mode when .git is valid", async () => {
    await withClient(async (client) => {
      const gitRoot = repoOf("node-express");
      const res = await client.callTool({
        name: "cdas_evaluate_design",
        arguments: {
          root: gitRoot,
        },
      });

      expect(res.isError).toBeFalsy();
      const content = res.content as Array<{ type: string; text: string }>;
      const parsed = JSON.parse(content[0]!.text);
      expect(parsed.sourceBinding.mode).toBe("GIT");
      expect(parsed.details.releaseAuthorization).toBe("BLOCKED_PENDING_STAGE_14");
    });
  });

  it("fails closed when .git is present but invalid or corrupted without silent downgrade", async () => {
    const bogusDir = tempDir("bogus-git");
    mkdirSync(join(bogusDir, ".git", "objects"), { recursive: true });
    mkdirSync(join(bogusDir, ".git", "refs"), { recursive: true });
    writeFileSync(join(bogusDir, ".git", "HEAD"), "ref: refs/heads/master\n");
    writeFileSync(join(bogusDir, ".git", "config"), "[core]\n\trepositoryformatversion = 9999\n");
    writeFileSync(join(bogusDir, "index.ts"), "export const x = 1;\n");

    try {
      const res = await evaluateDesignTool({ root: bogusDir });
      expect(res.ok).toBe(false);
      const parsed = JSON.parse(res.text);
      expect(parsed.status).toBe("INCONCLUSIVE");
      expect(parsed.reasonCodes).toContain("EVALUATION_ERROR");
      expect(parsed.limitations.some((l: string) => l.includes("GIT_METADATA_INVALID"))).toBe(true);
    } finally {
      rmSync(bogusDir, { recursive: true, force: true });
    }
  });
});
