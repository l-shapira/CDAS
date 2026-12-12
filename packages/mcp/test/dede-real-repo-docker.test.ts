import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { expect, it } from "vitest";
import { testTempPath } from "../../store/test/helpers.js";

const root = process.env.CDAS_INTEGRATION_REPO_ROOT;
// Stage 15 supports a six-hour run budget. Keep the outer MCP and Vitest limits
// above that budget so the harness cannot report a test failure first.
const MCP_TIMEOUT_MS = 6 * 60 * 60_000 + 30 * 60_000;
const TEST_TIMEOUT_MS = MCP_TIMEOUT_MS + 5 * 60_000;

it.skipIf(process.env.CDAS_INTEGRATION !== "1" || !root)("runs full CDAS against the supplied repository root", async () => {
  const reviewRoot = resolve(root!);
  const config = testTempPath(import.meta.url, "real-repository-config.json");
  const memory = testTempPath(import.meta.url, "real-repository-memory");
  writeFileSync(config, JSON.stringify({
    schema: "cdas.config.v1",
    memory_dir: memory,
    temp_dir: process.env.CDAS_TEMP_DIR,
    setup: { downloads: "registry_only", dependency_source: "download_pinned", logging: "on", toolchain_updates: "off", run_approval: "once_per_project" },
  }));
  const client = new Client({ name: "dede-real-repository", version: "1" });
  await client.connect(new StdioClientTransport({
    command: process.execPath,
    args: [join(import.meta.dirname, "../dist/main.js"), "--config", config],
    env: Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
  }));
  try {
    const started = Date.now();
    const response = await client.callTool({ name: "cdas_test", arguments: { root: reviewRoot, authorize: true, approve_download: true } }, undefined, { timeout: MCP_TIMEOUT_MS });
    const elapsedMs = Date.now() - started;
    const result = JSON.parse((response.content as Array<{ text: string }>)[0]!.text) as Record<string, unknown>;
    const evidence = process.env.CDAS_INTEGRATION_EVIDENCE;
    if (evidence) {
      mkdirSync(evidence, { recursive: true });
      writeFileSync(join(evidence, "response.json"), JSON.stringify(result, null, 2));
      writeFileSync(join(evidence, "timing.json"), JSON.stringify({ root: reviewRoot, elapsedMs }, null, 2));
      const manifestPath = (result.run_manifest as { path?: string } | undefined)?.path;
      if (manifestPath) writeFileSync(join(evidence, "run-manifest-path.txt"), `${manifestPath}\n`);
    }
    expect(response.isError, JSON.stringify(result)).not.toBe(true);
    expect(result.status, JSON.stringify(result)).toBeTypeOf("string");
    expect(result.commands, JSON.stringify(result)).toBeDefined();
  } finally {
    await client.close();
  }
}, TEST_TIMEOUT_MS);
