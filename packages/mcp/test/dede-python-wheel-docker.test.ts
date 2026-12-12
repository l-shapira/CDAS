import { describe, expect, it } from "vitest";
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { BUILD_BACKENDS } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { createServer } from "../src/server.js";
import { NO_CONFIG } from "../src/config.js";

describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("normal MCP isolated locked Python wheel acceptance", () => {
  it("acquires a real locked wheel, installs offline and tests its import in one Linux worker", async () => {
    const pkg = BUILD_BACKENDS.find(p => p.name === "flit-core")!, wheel = pkg.files[0]!;
    const files = { "api/pyproject.toml": `[project]\nname="api"\nversion="1.0.0"\ndependencies=["flit-core==${pkg.version}"]\n`, "api/.python-version": "3.14.8",
      "api/pylock.toml": `lock-version="1.0"\n[[packages]]\nname="${pkg.name}"\nversion="${pkg.version}"\n[[packages.wheels]]\nname="${wheel.filename}"\nurl="${wheel.url}"\n[packages.wheels.hashes]\nsha256="${wheel.sha256}"\n`,
      "api/test_value.py": "import flit_core\nimport sys\ndef test_locked_dependency():\n assert flit_core.__version__ == '4.1.0'\n assert sys.prefix.startswith('/work/.cdas-python/')\n print('LOCKED_PYTHON_ASSERTION_PASSED')\n" };
    const root = fixtureRepo(files), scratch = testTempPath(import.meta.url, "scratch"); mkdirSync(scratch, { recursive: true });
    const server = createServer({ ...NO_CONFIG, memory_dir: testTempPath(import.meta.url, "memory"), cache_dir: process.env.CDAS_CACHE_ROOT!, scratch_dir: scratch,
      setup: { downloads: "registry_only", dependency_source: "download_pinned", logging: "on", toolchain_updates: "off" } });
    const [a, b] = InMemoryTransport.createLinkedPair(); await server.connect(a);
    const client = new Client({ name: "locked-python-acceptance", version: "1" }); await client.connect(b);
    try {
      const response = await client.callTool({ name: "cdas_test", arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: 1_200_000 });
      const body = JSON.parse((response.content as Array<{ text: string }>)[0]!.text);
      if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
        mkdirSync(process.env.DEDE_ACCEPTANCE_EVIDENCE, { recursive: true });
        writeFileSync(join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "python-wheel-response.json"), JSON.stringify(body, null, 2));
        if (body.run_manifest?.path && existsSync(body.run_manifest.path)) cpSync(dirname(dirname(body.run_manifest.path)), join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "python-review"), { recursive: true });
      }
      expect(body.status, JSON.stringify(body)).toBe("EXECUTED");
      expect(body.worker_session?.cleanup_verified).toBe(true);
      expect(body.commands.some((c: { stdout: string }) => c.stdout.includes("LOCKED_PYTHON_ASSERTION_PASSED"))).toBe(true);
      expect(body.commands.some((c: { command: string; exit_code: number }) => c.command.includes("offline locked wheel install") && c.exit_code === 0)).toBe(true);
      expect(body.run_manifest?.complete).toBe(true);
      const bundle = JSON.parse(readFileSync(body.environment_specification.final, "utf8"));
      expect(bundle.document.plan.inputs.context.overlays.some((o: { path: string; origin: string }) => o.path === ".cdas-test-harness.py" && o.origin === "generated")).toBe(true);
      for (const [path, content] of Object.entries(files)) expect(readFileSync(join(root, path), "utf8")).toBe(content);
    } finally { await client.close(); await server.close(); }
  }, 1_200_000);
});
