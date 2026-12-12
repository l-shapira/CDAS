import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, parse } from "node:path";
import { pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import { testTempRoot } from "../../store/test/helpers.js";
import { currentStage0, withStage0 } from "../src/stage0.js";
import { captureReviewStage0 } from "../src/dede.js";
import { createRuntimeStorageContext, ensureRuntimeStorage } from "../src/runtime-paths.js";
import { inventoryTool } from "../src/inventory.js";
import { recordAndReport } from "../src/report-record.js";

const base = mkdtempSync(join(testTempRoot(import.meta.url), "storage spaces \u03a9-"));
afterAll(() => rmSync(base, { recursive: true, force: true }));
const selected = join(base, "selected temp");
const paths = ensureRuntimeStorage({ temp: selected, cache: join(selected, "cache"), scratch: join(selected, "workspaces"), reports: join(selected, "reports"), memory: join(selected, "memory") });
const configPath = join(base, "config.json");
writeFileSync(configPath, JSON.stringify({ schema: "cdas.config.v1", temp_dir: paths.temp, cache_dir: paths.cache, scratch_dir: paths.scratch, reports_dir: paths.reports, memory_dir: paths.memory }));
const configUrl = pathToFileURL(join(import.meta.dirname, "../dist/config.js")).href;
const runtimeUrl = pathToFileURL(join(import.meta.dirname, "../dist/runtime-paths.js")).href;

describe("ARCHFIX storage portability (native process/filesystem observation)", () => {
  it("P01/P02/P03/P06 launches from another drive/directory and keeps controlled subprocess temp under the Unicode selected root", () => {
    const cwd = process.platform === "win32" ? [parse(process.cwd()).root, process.env.SystemRoot!].find((candidate) => parse(candidate).root.toLowerCase() !== parse(paths.temp).root.toLowerCase()) ?? process.env.SystemRoot! : "/";
    expect(cwd).not.toBe(paths.temp);
    const script = `import {loadConfig} from ${JSON.stringify(configUrl)}; import {applyRuntimeTempEnvironment} from ${JSON.stringify(runtimeUrl)}; import {tmpdir} from 'node:os'; import {mkdtempSync,writeFileSync} from 'node:fs'; import {join} from 'node:path'; const cfg=loadConfig(['--config',process.argv[1]],process.env); applyRuntimeTempEnvironment(process.env,cfg.temp_dir); const scratch=mkdtempSync(join(tmpdir(),'child-')); writeFileSync(join(scratch,'result.txt'),'7'); console.log(JSON.stringify({cfg,scratch,temp:tmpdir(),cwd:process.cwd()}));`;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", script, configPath], { cwd, encoding: "utf8", windowsHide: true, timeout: 20_000 });
    expect(child.status, child.stderr).toBe(0);
    const result = JSON.parse(child.stdout);
    expect(result.cfg.source).toBe(configPath);
    expect(result.temp).toBe(paths.temp);
    expect(result.scratch.startsWith(paths.temp)).toBe(true);
    expect(readFileSync(join(result.scratch, "result.txt"), "utf8")).toBe("7");
    expect(result.cfg.cache_dir).toBe(paths.cache);
    expect(result.cfg.scratch_dir).toBe(paths.scratch);
    expect(result.cfg.reports_dir).toBe(paths.reports);
  });
  it("P04/L01 fails startup with the explicit config source and reason without fallback", () => {
    const badConfig = join(base, "invalid.json");
    writeFileSync(badConfig, JSON.stringify({ schema: "cdas.config.v1", memory_dir: paths.memory, temp_dir: "relative-invalid-root" }));
    const child = spawnSync(process.execPath, [join(import.meta.dirname, "../dist/main.js"), "--config", badConfig], { cwd: base, encoding: "utf8", timeout: 20_000, windowsHide: true });
    expect(child.status).toBe(2);
    expect(child.stderr).toContain(badConfig);
    expect(child.stderr).toMatch(/temp_dir|absolute/);
    expect(child.stdout).toBe("");
  });
  it("P05/P10 retains Stage 0 storage through inventory and persistent reporting", async () => {
    const root = join(base, "subject"); mkdirSync(root);
    writeFileSync(join(root, "index.js"), "module.exports = 7;\n");
    const context = createRuntimeStorageContext(paths, configPath);
    const stage0 = await captureReviewStage0(root, [], context, paths.cache);
    const config = { source: configPath, memory_dir: paths.memory, cache_dir: paths.cache, temp_dir: paths.temp, scratch_dir: paths.scratch, reports_dir: paths.reports, runtime_storage: context };
    await withStage0(stage0, async () => {
      await Promise.resolve();
      expect(currentStage0()!.runtime_storage).toEqual(context);
      const result = inventoryTool({ root });
      expect(result.ok, result.text).toBe(true);
      const report = recordAndReport("cdas_inventory", { root }, { content: [{ type: "text", text: result.text }] }, 1, config);
      expect(report).not.toBeNull();
      expect(report!.startsWith(paths.reports)).toBe(true);
      expect(readFileSync(report!, "utf8")).toContain("cdas_inventory");
      expect(currentStage0()!.runtime_storage).toEqual(context);
    });
    expect(JSON.parse(readFileSync(stage0.artifact_path, "utf8")).runtime_storage).toEqual(context);
  });
});
