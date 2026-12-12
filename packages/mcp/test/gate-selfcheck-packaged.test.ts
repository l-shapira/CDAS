import { createHash } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { closeSync, mkdirSync, openSync, ftruncateSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { expect, it } from "vitest";
import { discoverDocker, dockerStateEnvValue } from "@cdas/runner";
import { testTempPath } from "../../store/test/helpers.js";
import { GATE_TOOLS } from "../src/gate-selfcheck.js";
import { buildId, loadedDedeArtifact } from "../src/build-id.js";

it.each([false, true])("runs Stage 14 through the compiled service with registration failure=%s", async (failRegistration) => {
  const base = testTempPath(import.meta.url, failRegistration ? "registration" : "isolation");
  const root = join(base, "project");
  const cache = join(base, "cache");
  mkdirSync(root, { recursive: true });
  const fd = openSync(join(root, "dataset.csv"), "w");
  try { ftruncateSync(fd, 512 * 1024 * 1024); } finally { closeSync(fd); }
  writeFileSync(join(root, "reviewed.sh"), "echo Stage14-packaged-fixture\n");
  const config = join(base, "config.json");
  writeFileSync(config, JSON.stringify({ schema: "cdas.config.v1", memory_dir: join(base, "memory"), setup: { downloads: "never", dependency_source: "none", run_approval: "ask_each_time", toolchain_updates: "off" } }));

  const args = [join(import.meta.dirname, "../dist/main.js"), "--config", config];
  const preload = join(base, "observe-registration.mjs");
  const trace = join(base, "design-receipt.txt");
  const design = pathToFileURL(join(import.meta.dirname, "../../design/dist/index.js")).href;
  writeFileSync(preload, `import { designReceiptRegistry } from ${JSON.stringify(design)};
import fs, { appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const trace = ${JSON.stringify(trace)};
const fail = ${JSON.stringify(failRegistration)};
const reviewed = ${JSON.stringify(root)};
const readdir = fs.readdirSync;
fs.readdirSync = function(path, ...args) {
  if (String(path) === reviewed && new Error().stack?.includes("candidate.js")) {
    appendFileSync(trace, "candidate traversed reviewed root\\n");
    throw new Error("Synthetic Stage 14 candidate reached the reviewed root");
  }
  return readdir.call(this, path, ...args);
};
syncBuiltinESMExports();
const register = designReceiptRegistry.registerReceipt.bind(designReceiptRegistry);
designReceiptRegistry.registerReceipt = (receipt, ...args) => {
  if (!receipt.receipt_id.startsWith("SWEEP-SELFCHECK-S13-")) return register(receipt, ...args);
  if (fail) throw new Error("injected registration failure");
  const digest = register(receipt, ...args);
  appendFileSync(trace, "registered " + receipt.receipt_id + "\\n");
  return digest;
};
const revoke = designReceiptRegistry.revokeReceipt.bind(designReceiptRegistry);
designReceiptRegistry.revokeReceipt = (id, ...args) => {
  const result = revoke(id, ...args);
  if (id.startsWith("SWEEP-SELFCHECK-S13-")) appendFileSync(trace, "revoked " + id + "\\n");
  return result;
};
`);
  args.unshift("--import", pathToFileURL(preload).href);
  const env = Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined));
  const docker = discoverDocker();
  env.CDAS_DOCKER_STATE = dockerStateEnvValue({ state: "UNAVAILABLE", reason: "Stage 14 test has no Docker dependency", program: docker.bin, ready: false, waited_ms: 0 }, docker.bin);
  delete env.DOCKER_CONTEXT;
  env.DOCKER_HOST = "tcp://127.0.0.1:1";
  const client = new Client({ name: "packaged-stage14", version: "1" });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args,
    env: { ...env, CDAS_CACHE_ROOT: cache, CDAS_REPORTS_DIR: join(base, "reports"), CDAS_LOCAL_REVIEW: "0" },
  }));
  try {
    const statusResult = await client.callTool({ name: "cdas_get_status", arguments: {} });
    const status = JSON.parse((statusResult.content as Array<{ text: string }>)[0]!.text);
    expect(status.build_id).toBe(buildId());
    expect(status.build_id).toMatch(/^[a-f0-9]{16}$/);
    expect(status.dede_artifact).toEqual(loadedDedeArtifact());
    const workspace = new URL("../../dede/", import.meta.url);
    const dist = fileURLToPath(new URL("dist/", workspace));
    expect(realpathSync(fileURLToPath(import.meta.resolve("@cdas/dede")))).toBe(realpathSync(join(dist, "index.js")));
    const { version } = JSON.parse(readFileSync(new URL("package.json", workspace), "utf8"));
    const files = readdirSync(dist, { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => relative(dist, join(entry.parentPath, entry.name)).replaceAll("\\", "/"))
      .sort();
    const lines = files.map(file => `${file}:${createHash("sha256").update(readFileSync(join(dist, file))).digest("hex")}\n`);
    expect(status.dede_artifact).toEqual({ version, distribution_sha256: createHash("sha256").update(lines.join("")).digest("hex") });
    const response = await client.callTool({ name: "cdas_test", arguments: { root, deny: ["dataset.csv"], ...(!failRegistration ? { sweep_toolchain: { operation: "baseline" } } : {}) } }, undefined, { timeout: 150_000 });
    const content = response.content as Array<{ text: string }>;
    const reportPath = content.find(item => item.text.startsWith("CDAS report: "))?.text.slice("CDAS report: ".length);
    expect(reportPath, JSON.stringify(content)).toBeTruthy();
    const report = readFileSync(reportPath!, "utf8");
    const summary = content.find(item => item.text.startsWith("CDAS tools in this run"))?.text ?? "";
    const summaryRows = [...summary.matchAll(/^- (cdas_[a-z0-9_]+): ([A-Z_]+)/gm)].map(([, tool, status]) => [tool, status]);
    const reportRows = [...report.matchAll(/^- (cdas_[a-z0-9_]+): ([A-Z_]+); invoked=/gm)].map(([, tool, status]) => [tool, status]);
    expect(summaryRows.sort()).toEqual(reportRows.sort());
    expect(summary).toContain(`cdas_toolchain: ${failRegistration ? "NOT_RUN" : "COMPLETED"}`);
    for (const tool of ["cdas_validate_finding", "cdas_run_poc", "cdas_chain_findings", "cdas_replay_request"]) {
      expect(summary).toContain(`${tool}: NOT_RUN`);
    }
    for (const tool of GATE_TOOLS) {
      expect(summary).toContain(`${tool}: ${failRegistration ? "ERROR" : "COMPLETED"}`);
      expect(report).toContain(`${tool}: ${failRegistration ? "ERROR; invoked=false" : "COMPLETED; invoked=true"}`);
    }
    if (failRegistration) {
      expect(report.match(/^Shared failure /gm)).toHaveLength(1);
      expect(report).toContain("injected registration failure");
    } else {
      expect(summary).toContain("cdas_verify_release_authorization: COMPLETED (REFUSED)");
      expect(summary).toContain("cdas_revoke_decision: COMPLETED (REVOKED)");
      expect(report).toContain("synthetic release self-check");
      expect(readFileSync(trace, "utf8")).toMatch(/^registered (SWEEP-SELFCHECK-S13-\S+)\nrevoked \1\n$/);
    }
  } finally { await client.close(); }
}, 180_000);
