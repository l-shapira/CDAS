import { describe, expect, it } from "vitest";
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ENV_DEFAULTS } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { createServer } from "../src/server.js";
import { NO_CONFIG } from "../src/config.js";

describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("normal MCP DEDE exported execution", () => {
  it("cdas_build and cdas_test install a nonempty locked dependency and consume the published instructions", async () => {
    const files = {
      "app/package.json": JSON.stringify({ name: "dede-mcp-live", version: "1.0.0", engines: { node: ENV_DEFAULTS.node.version }, dependencies: { semver: "7.7.3" }, scripts: { build: "node build.cjs", test: "node --test --test-reporter=tap test.cjs" } }),
      "app/package-lock.json": JSON.stringify({ name: "dede-mcp-live", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "dede-mcp-live", version: "1.0.0", dependencies: { semver: "7.7.3" }, engines: { node: ENV_DEFAULTS.node.version } }, "node_modules/semver": { version: "7.7.3", resolved: "https://registry.npmjs.org/semver/-/semver-7.7.3.tgz", integrity: "sha512-SdsKMrI9TdgjdweUSR9MweHA4EJ8YxHn8DFaDisvhVlUOe4BF1tLD7GAj0lIqWVl+dPb/rExr0Btby5loQm20Q==", bin: { semver: "bin/semver.js" }, engines: { node: ">=10" } } } }),
      "app/build.cjs": "const fs=require('fs'); const semver=require('semver'); if(!semver.satisfies(process.versions.node,'>=22')) throw Error('wrong runtime');if(process.cwd()!=='/work/app')throw Error('wrong cwd'); fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/value.cjs','module.exports=42;');console.log('MCP_DEDE_BUILD_OK');\n",
      "app/test.cjs": "const {test}=require('node:test'); const assert=require('node:assert/strict'); test('locked dependency and built artifact work',()=>{assert.equal(process.cwd(),'/work/app');assert.equal(require('semver').valid('7.7.3'),'7.7.3');assert.equal(require('./dist/value.cjs'),42);assert.notEqual(process.getuid(),0);});\n",
    };
    const root = fixtureRepo(files), cache = process.env.CDAS_CACHE_ROOT!;
    const server = createServer({ ...NO_CONFIG, memory_dir: testTempPath(import.meta.url, "memory"), cache_dir: cache, setup: { downloads: "registry_only", dependency_source: "download_pinned", logging: "on", toolchain_updates: "off" } });
    const [a, b] = InMemoryTransport.createLinkedPair(); await server.connect(a);
    const client = new Client({ name: "dede-acceptance", version: "1" }); await client.connect(b);
    try {
      for (const name of ["cdas_build", "cdas_test"]) {
        const response = await client.callTool({ name, arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: 1800000 });
        const body = JSON.parse((response.content as Array<{ text: string }>)[0]!.text);
        expect(body.status, JSON.stringify(body)).toBe("EXECUTED");
        expect(body.environment_specification?.initial).toBeTruthy(); expect(body.environment_specification?.final).toBeTruthy();
        const bundle = JSON.parse(readFileSync(body.environment_specification.final, "utf8"));
        const observations = bundle.document.reconciliation.observations;
        expect(bundle.document.reconciliation.gaps.filter((gap: { requirement: string }) => gap.requirement.endsWith(":cwd")).every((gap: { disposition: string }) => gap.disposition === "resolved")).toBe(true);
        const installed = observations.filter((o: { kind: string }) => o.kind === "installation");
        expect(installed.length).toBeGreaterThan(0);
        expect(installed.every((o: { outcome: string }) => o.outcome === "succeeded")).toBe(true);
        expect(bundle.document.plan.recipes.flatMap((r: { commands: unknown[] }) => r.commands).some((c: { argv: string[] }) => c.argv.includes("ci"))).toBe(true);
        expect(observations.some((o: { controls: { status: string; value?: { network: string } } }) => o.controls.status === "available" && o.controls.value?.network === "none")).toBe(true);
        if (name === "cdas_test") expect(observations.some((o: { hostResults: { status: string; value?: { authority: string; verdict: string; passed: number } } }) => o.hostResults.status === "available" && o.hostResults.value?.authority === "CDAS" && o.hostResults.value.verdict === "passing-tests" && o.hostResults.value.passed === 1)).toBe(true);
        if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
          const destination = join(process.env.DEDE_ACCEPTANCE_EVIDENCE, name); mkdirSync(destination, { recursive: true });
          cpSync(dirname(body.environment_specification.final), join(destination, "bundle"), { recursive: true });
          writeFileSync(join(destination, "response.json"), JSON.stringify(body, null, 2));
        }
      }
      for (const [path, content] of Object.entries(files)) expect(readFileSync(join(root, path), "utf8")).toBe(content);
    } finally { await client.close(); await server.close(); }
  }, 2400000);
});
