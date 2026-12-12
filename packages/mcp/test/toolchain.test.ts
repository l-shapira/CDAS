import { afterAll, describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { discoverEnvironment, resolveEnvironment, planEnvironmentRecipe, NODE_IMAGES, createToolchainManager, discoverDocker, dockerExec } from "@cdas/runner";
import { applyToolchainSelections } from "../src/toolchain.js";
import { environmentExecutionTool } from "../src/environment-execution.js";
import { createServer } from "../src/server.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { testTempRoot } from "../../store/test/helpers.js";

describe("review Toolchain Manager selection", () => {
  it("T12/L05/L10 retains the initial selection and records an explicit substitution in the recipe", () => {
    const requested = NODE_IMAGES[0]!; const earlier = NODE_IMAGES[1]!;
    const read = (p: string) => p === "package.json" ? JSON.stringify({ name: "fixture", version: "1.0.0", engines: { node: requested.version } }) : null;
    const resolution = resolveEnvironment(discoverEnvironment({ paths: ["package.json"], read }), read);
    const state = { [`node-${requested.version}`]: earlier.version };
    const snapshot = { ...state };
    const managed = applyToolchainSelections(resolution, snapshot);
    state[`node-${requested.version}`] = requested.version;
    expect(managed.records).toContainEqual({ component_id: `node-${requested.version}`, requested_version: requested.version, selected_version: earlier.version, executed_version: null, relationship: "SUBSTITUTED" });
    const plan = planEnvironmentRecipe(managed.resolution, read);
    expect(plan.status, JSON.stringify(plan.blockers)).toBe("READY_FOR_FETCH");
    expect(plan.recipe!.baseImage.reference).toBe(earlier.image);
    expect(resolution.units[0]!.components.find((c) => c.name === "node")!.version).toBe(requested.version);
  });
});

const daemon = await dockerExec(discoverDocker(), ["info", "--format", "{{.OSType}}"]);
const live = process.env.CDAS_INTEGRATION === "1" && daemon.ok && daemon.stdout.trim() === "linux";
const root = mkdtempSync(join(testTempRoot(import.meta.url), "managed-review-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
it.skipIf(!live)("T02/T03/T06/T11/T12/T15/L05/L10 actual selected versions execute through MCP and retain active review identity", async ({ signal }) => {
  const current = NODE_IMAGES[0]!; const earlier = NODE_IMAGES[1]!;
  const subject = join(root, "source spaces \u03a9"); mkdirSync(subject);
  writeFileSync(join(subject, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0", engines: { node: current.version }, scripts: { build: "node check.js" } }));
  writeFileSync(join(subject, "check.js"), "console.log('EXECUTED_RUNTIME='+process.version);\n");
  const cache = join(root, "cache");
  const manager = createToolchainManager(cache);
  const id = `node-${current.version}`;
  const server = createServer({ source: null, memory_dir: join(root, "memory"), cache_dir: cache, setup: { downloads: "registry_only" } });
  const client = new Client({ name: "archfix-live", version: "1" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport); await client.connect(clientTransport);
  const body = (r: unknown) => JSON.parse((r as { content: Array<{ text: string }> }).content[0]!.text);
  try {
    const installed = await client.callTool({ name: "cdas_toolchain", arguments: { operation: "install", component_id: id, version: earlier.version } }, undefined, { timeout: 600_000, signal });
    expect(body(installed)).toMatchObject({ ok: true });
    const selected = await client.callTool({ name: "cdas_toolchain", arguments: { operation: "select", component_id: id, version: earlier.version } });
    expect(body(selected)).toMatchObject({ ok: true });
    const built = body(await client.callTool({ name: "cdas_build", arguments: { root: subject, authorize: true, approve_download: true } }, undefined, { timeout: 1800_000, signal }));
    expect(built.status, JSON.stringify(built)).toBe("EXECUTED");
    expect(built.image_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(built.commands.some((c: { stdout: string }) => c.stdout.includes(`EXECUTED_RUNTIME=v${earlier.version}`))).toBe(true);
    expect(built.toolchains).toContainEqual(expect.objectContaining({ requested_version: current.version, selected_version: earlier.version, executed_version: earlier.version, relationship: "SUBSTITUTED", image_digest: built.image_digest }));

    // Snapshot is captured synchronously before the first await in environmentExecutionTool.
    const active = environmentExecutionTool("build", { root: subject, authorize: true, downloads: "registry_only", toolchainManager: manager, signal });
    expect((await manager.select(id, current.version)).ok).toBe(true);
    const original = JSON.parse((await active).text);
    expect(original.status, JSON.stringify(original)).toBe("EXECUTED");
    expect(original.commands.some((c: { stdout: string }) => c.stdout.includes(`EXECUTED_RUNTIME=v${earlier.version}`))).toBe(true);
    const next = JSON.parse((await environmentExecutionTool("build", { root: subject, authorize: true, downloads: "registry_only", toolchainManager: manager, signal })).text);
    expect(next.status, JSON.stringify(next)).toBe("EXECUTED");
    expect(next.commands.some((c: { stdout: string }) => c.stdout.includes(`EXECUTED_RUNTIME=v${current.version}`))).toBe(true);
    expect((await manager.select(id, earlier.version)).ok).toBe(true);
    expect((await manager.resolve(id)).ok).toBe(true);
  } finally { await client.close(); await server.close(); }
}, 35 * 60_000);
