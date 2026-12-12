import { describe, expect, it } from "vitest";
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ENV_DEFAULTS } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { createServer } from "../src/server.js";
import { NO_CONFIG } from "../src/config.js";

describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("normal MCP companion observations", () => {
  it("preserves Redis state between exported actions in one worker and records readiness separately", async () => {
    const root = fixtureRepo({
      "package.json": JSON.stringify({ name: "dede-service", engines: { node: ENV_DEFAULTS.node.version }, scripts: { build: "node app.js", test: "node --test --test-reporter=tap service.test.cjs" } }),
      "package-lock.json": JSON.stringify({ name: "dede-service", lockfileVersion: 3, packages: { "": { name: "dede-service", engines: { node: ENV_DEFAULTS.node.version } } } }),
      "compose.yaml": "services:\n  redis:\n    image: redis:7\n    ports: ['6379:6379']\n",
      "redis.cjs": "const net=require('node:net'); exports.query=command=>new Promise((resolve,reject)=>{const socket=net.createConnection({host:'127.0.0.1',port:6379});socket.setTimeout(5000,()=>socket.destroy(new Error('Redis timed out')));socket.on('error',reject);socket.on('connect',()=>socket.write(command+'\\r\\n'));socket.once('data',data=>{socket.end();resolve(data.toString());});});",
      "app.js": "const {query}=require('./redis.cjs'); query('SET dede-session retained').then(value=>{if(value!=='+OK\\r\\n')throw new Error(value);console.log('DEDE_SERVICE_BUILD');}).catch(error=>{console.error(error);process.exitCode=1;});",
      "service.test.cjs": "const {test}=require('node:test');const assert=require('node:assert/strict');const {query}=require('./redis.cjs');test('state survives the preceding build action',async()=>{assert.equal(await query('GET dede-session'),'$8\\r\\nretained\\r\\n');console.log('DEDE_SERVICE_STATE_RETAINED');});",
    });
    const server = createServer({ ...NO_CONFIG, memory_dir: testTempPath(import.meta.url, "memory"), cache_dir: process.env.CDAS_CACHE_ROOT!, setup: { downloads: "registry_only", logging: "on", toolchain_updates: "off" } });
    const [a, b] = InMemoryTransport.createLinkedPair(); await server.connect(a);
    const client = new Client({ name: "dede-service-acceptance", version: "1" }); await client.connect(b);
    try {
      const response = await client.callTool({ name: "cdas_test", arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: 1200000 });
      const result = JSON.parse((response.content as Array<{ text: string }>)[0]!.text);
      if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
        const destination = join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "services"); mkdirSync(destination, { recursive: true });
        writeFileSync(join(destination, "response.json"), JSON.stringify(result, null, 2));
        if (result.environment_specification?.final) cpSync(dirname(result.environment_specification.final), join(destination, "bundle"), { recursive: true });
        if (result.run_manifest?.path) cpSync(dirname(dirname(result.run_manifest.path)), join(destination, "review"), { recursive: true });
      }
      expect(result.status, JSON.stringify(result)).toBe("EXECUTED");
      expect(result.worker_session?.cleanup_verified).toBe(true);
      expect(result.run_manifest?.complete).toBe(true);
      const bundle = JSON.parse(readFileSync(result.environment_specification.final, "utf8"));
      const observations = bundle.document.reconciliation.observations;
      expect(observations.some((observation: { kind: string; executor: string; outcome: string; properties: Record<string, { value?: unknown }> }) => observation.kind === "property" && observation.executor === "CDAS.companion-readiness" && observation.outcome === "succeeded" && observation.properties["service.redis.ready"]?.value === true)).toBe(true);
      expect(bundle.document.reconciliation.gaps.some((gap: { requirement: string; disposition: string }) => gap.requirement.endsWith(":service:redis") && gap.disposition === "resolved")).toBe(true);
      expect(result.commands.some((command: { stdout: string }) => command.stdout.includes("DEDE_SERVICE_BUILD"))).toBe(true);
      expect(result.commands.some((command: { stdout: string }) => command.stdout.includes("DEDE_SERVICE_STATE_RETAINED"))).toBe(true);
      const actions = observations.filter((observation: { kind: string }) => ["execution", "installation"].includes(observation.kind));
      expect(actions.length).toBeGreaterThan(1);
      for (const action of actions) expect(action.properties["worker.containerId"].value).toBe(result.worker_session.container_id);
    } finally { await client.close(); await server.close(); }
  }, 1200000);
});
