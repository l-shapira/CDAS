import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { ConfigError, loadConfig } from "../src/config.js";
import { createServer } from "../src/server.js";
import { SETUP_DEFAULTS, SETUP_INSTRUCTIONS, SetupSchema, effectiveSetup, saveSetup, setupReport } from "../src/setup.js";

const TMP = testTempPath(import.meta.url, "setup-tests");
const tmpDir = () => { mkdirSync(TMP, { recursive: true }); return mkdtempSync(join(TMP, "t-")); };
const baseConfig = (extra: object = {}) => ({ schema: "cdas.config.v1", memory_dir: testTempPath(import.meta.url, "setup-mem"), ...extra });
const load = (obj: unknown) => loadConfig(["--config", "E:\\x\\cdas-config.json"], {}, () => JSON.stringify(obj));

describe("Stage 10.9 setup options", () => {
  it("a config with no setup object gives every default and never blocks", () => {
    const cfg = load(baseConfig());
    expect(cfg.setup ?? null).toBeNull();
    expect(effectiveSetup(cfg.setup, {})).toEqual(SETUP_DEFAULTS);
    expect(SETUP_DEFAULTS).toEqual({ dependency_source: "download_pinned", downloads: "ask_each_time", image_setup: "on_first_use", run_approval: "ask_each_time", logging: "on", toolchain_updates: "off" });
  });

  it("a partial setup object keeps the given value and defaults the rest", () => {
    const cfg = load(baseConfig({ setup: { downloads: "never" } }));
    expect(effectiveSetup(cfg.setup, {})).toEqual({ ...SETUP_DEFAULTS, downloads: "never" });
    const rep = setupReport(cfg.setup, null, {});
    expect(rep.downloads).toEqual({ value: "never", from: "user" });
    expect(rep.dependency_source).toEqual({ value: "download_pinned", from: "default" });
    expect(rep.cache_root).toEqual({ value: null, from: "default" });
  });

  it.each([
    ["dependency_source", "sometimes"], ["downloads", "always"], ["image_setup", "later"], ["run_approval", "never_ask"],
  ])("rejects an unknown %s value", (key, value) => {
    expect(() => load(baseConfig({ setup: { [key]: value } }))).toThrow(ConfigError);
  });

  it("rejects an unknown key inside setup", () => {
    expect(() => load(baseConfig({ setup: { speed: "fast" } }))).toThrow(ConfigError);
  });

  it("the CDAS_LOCAL_REVIEW environment variable wins over run_approval and is reported as user-set", () => {
    expect(effectiveSetup({ run_approval: "ask_each_time" }, { CDAS_LOCAL_REVIEW: "1" }).run_approval).toBe("all_local_reviews");
    expect(effectiveSetup({ run_approval: "once_per_project" }, { CDAS_LOCAL_REVIEW: "true" }).run_approval).toBe("all_local_reviews");
    expect(setupReport(null, null, { CDAS_LOCAL_REVIEW: "1" }).run_approval).toEqual({ value: "all_local_reviews", from: "user" });
    expect(effectiveSetup({ run_approval: "once_per_project" }, {}).run_approval).toBe("once_per_project");
  });

  it("the connection instructions list all five options with the defaults marked", () => {
    for (const w of ["Where should CDAS keep review files?", "dependency_source", "downloads", "image_setup", "run_approval", "download_pinned (default)", "ask_each_time (default)", "on_first_use (default)", "Blank setup answers are not saved", "CDAS_LOCAL_REVIEW", "CDAS_RUN_LOG", "persist across sessions", "app-default mode", "does not prebuild", "Source review can proceed"]) expect(SETUP_INSTRUCTIONS).toContain(w);
  });

  it("saveSetup validates with the same schema and merges into the file without touching other fields", () => {
    const dir = tmpDir();
    const file = join(dir, "cdas-config.json");
    writeFileSync(file, JSON.stringify(baseConfig({ cache_dir: "cache" })));
    expect(saveSetup(file, { downloads: "never" })).toMatchObject({ ok: true });
    expect(saveSetup(file, { image_setup: "now" })).toMatchObject({ ok: true });
    const bad = saveSetup(file, { downloads: "sometimes" });
    expect(bad.ok).toBe(false);
    const saved = JSON.parse(readFileSync(file, "utf8"));
    expect(saved.setup).toEqual({ downloads: "never", image_setup: "now" });
    expect(saved.cache_dir).toBe("cache");
    expect(saved.memory_dir).toBe(testTempPath(import.meta.url, "setup-mem"));
  });

  it("cdas_get_status reports the five values with their source and saves with `set`", async () => {
    const dir = tmpDir();
    const file = join(dir, "cdas-config.json");
    writeFileSync(file, JSON.stringify(baseConfig()));
    const server = createServer({ memory_dir: testTempPath(import.meta.url, "setup-mem"), source: file, setup: null });
    const [a, b] = InMemoryTransport.createLinkedPair();
    const c = new Client({ name: "t", version: "0" });
    await Promise.all([server.connect(a), c.connect(b)]);
    const call = async (args: object) => JSON.parse(((await c.callTool({ name: "cdas_get_status", arguments: args })) as { content: { text: string }[] }).content[0]!.text);
    const first = await call({});
    expect(first.setup.downloads).toEqual({ value: "ask_each_time", from: "default" });
    const second = await call({ set: { downloads: "never" } });
    expect(second.setup.downloads).toEqual({ value: "never", from: "user" });
    expect(JSON.parse(readFileSync(file, "utf8")).setup).toEqual({ downloads: "never" });
    const rejected = (await c.callTool({ name: "cdas_get_status", arguments: { set: { run_approval: "bogus" } } })) as { isError?: boolean; content: { text: string }[] };
    expect(rejected.isError).toBe(true);
    expect(rejected.content[0]!.text).toContain("setup value not accepted");
    expect(JSON.parse(readFileSync(file, "utf8")).setup).toEqual({ downloads: "never" });
  }, 60000);

  it("elicits missing setup on request and saves an NVD file path without returning the key", async () => {
    const dir = tmpDir();
    const file = join(dir, "cdas-config.json");
    const nvdFile = join(dir, "nvd.env");
    const key = "synthetic-setup-test-key";
    writeFileSync(file, JSON.stringify(baseConfig()));
    writeFileSync(nvdFile, `NVD_API_KEY=${key}\n`);
    const previousKey = process.env.NVD_API_KEY;
    const previousFile = process.env.NVD_ENV_FILE;
    delete process.env.NVD_API_KEY;
    delete process.env.NVD_ENV_FILE;
    const server = createServer(loadConfig(["--config", file], {}));
    const [a, b] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "setup-form-test", version: "0" }, { capabilities: { elicitation: { form: {} } } });
    let forms = 0;
    client.setRequestHandler(ElicitRequestSchema, (request) => {
      forms++;
      const properties = request.params.requestedSchema.properties;
      expect(Object.keys(properties)).toEqual(expect.arrayContaining(["temp_dir", "nvd_env_file", "dependency_source", "downloads", "image_setup", "run_approval", "logging", "toolchain_updates"]));
      for (const key of ["temp_dir", "nvd_env_file", "dependency_source", "downloads", "image_setup", "run_approval", "logging", "toolchain_updates"]) {
        expect(properties[key]!.description).toMatch(/default/i);
        expect(properties[key]!.description).toMatch(/blank/i);
        expect(properties[key]!.description).toMatch(/persists|session only/i);
      }
      expect(properties.nvd_env_file).toMatchObject({ type: "string", title: "Where is your NVD API key file?" });
      return { action: "accept", content: { nvd_env_file: nvdFile, downloads: "never" } };
    });
    try {
      await Promise.all([server.connect(a), client.connect(b)]);
      const call = () => client.callTool({ name: "cdas_get_status", arguments: { interactive_setup: true } });
      const result = await call();
      expect(result.isError).toBeUndefined();
      const content = (result as { content: { text: string }[] }).content;
      expect(JSON.parse(content[0]!.text).nvd).toMatchObject({ configured: true, source: "nvd.env" });
      expect(JSON.stringify(result)).not.toContain(key);
      expect(loadConfig(["--config", file], {}).setup).toEqual({ nvd_env_file: nvdFile, downloads: "never" });
      expect(process.env.NVD_ENV_FILE).toBe(nvdFile);
      await call();
      expect(forms).toBe(1);
    } finally {
      await Promise.all([client.close(), server.close()]);
      if (previousFile === undefined) delete process.env.NVD_ENV_FILE; else process.env.NVD_ENV_FILE = previousFile;
      if (previousKey === undefined) delete process.env.NVD_API_KEY; else process.env.NVD_API_KEY = previousKey;
    }
  });

  it("shows the optional NVD file choice even when an environment key already works and restores saved paths on restart", async () => {
    const dir = tmpDir(), file = join(dir, "cdas-config.json"), nvdFile = join(dir, "nvd.env");
    writeFileSync(nvdFile, "NVD_API_KEY=synthetic-restart-key\n");
    writeFileSync(file, JSON.stringify(baseConfig({ setup: { logging: "off" } })));
    const oldKey = process.env.NVD_API_KEY, oldFile = process.env.NVD_ENV_FILE;
    process.env.NVD_API_KEY = "synthetic-process-key";
    delete process.env.NVD_ENV_FILE;
    const first = createServer(loadConfig(["--config", file], {}));
    const [a, b] = InMemoryTransport.createLinkedPair();
    const c = new Client({ name: "nvd-visible-test", version: "0" }, { capabilities: { elicitation: { form: {} } } });
    let requested = false;
    c.setRequestHandler(ElicitRequestSchema, request => {
      requested = true;
      expect(request.params.requestedSchema.properties).toHaveProperty("nvd_env_file");
      expect(request.params.requestedSchema.required ?? []).not.toContain("nvd_env_file");
      return { action: "accept", content: {} };
    });
    try {
      await Promise.all([first.connect(a), c.connect(b)]);
      await c.callTool({ name: "cdas_get_status", arguments: { interactive_setup: true } });
      expect(requested).toBe(true);
      await Promise.all([c.close(), first.close()]);
      delete process.env.NVD_API_KEY;
      writeFileSync(file, JSON.stringify(baseConfig({ setup: { logging: "off", nvd_env_file: nvdFile } })));
      const restarted = createServer(loadConfig(["--config", file], {}));
      const [x, y] = InMemoryTransport.createLinkedPair();
      const restartedClient = new Client({ name: "nvd-restart-test", version: "0" });
      await Promise.all([restarted.connect(x), restartedClient.connect(y)]);
      const result = await restartedClient.callTool({ name: "cdas_get_status", arguments: {} });
      expect(JSON.parse((result as { content: { text: string }[] }).content[0]!.text).nvd).toMatchObject({ configured: true, source: "nvd.env" });
      await Promise.all([restartedClient.close(), restarted.close()]);
    } finally {
      if (process.env.NVD_API_KEY === "synthetic-process-key" || process.env.NVD_API_KEY === undefined) { if (oldKey === undefined) delete process.env.NVD_API_KEY; else process.env.NVD_API_KEY = oldKey; }
      if (oldFile === undefined) delete process.env.NVD_ENV_FILE; else process.env.NVD_ENV_FILE = oldFile;
    }
  });

  it("validates and routes a changed temp root before saving it", async () => {
    const dir = tmpDir();
    const file = join(dir, "cdas-config.json");
    writeFileSync(file, JSON.stringify(baseConfig()));
    const nextTemp = join(dir, "selected temp root");
    const keys = ["CDAS_TEMP_DIR", "TEMP", "TMP", "TMPDIR", "CDAS_CACHE_ROOT"] as const;
    const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
    const server = createServer({ memory_dir: testTempPath(import.meta.url, "setup-mem"), source: file, setup: null });
    const [a, b] = InMemoryTransport.createLinkedPair();
    const c = new Client({ name: "temp-root-test", version: "0" });
    try {
      await Promise.all([server.connect(a), c.connect(b)]);
      const result = await c.callTool({ name: "cdas_get_status", arguments: { set: { temp_dir: nextTemp } } });
      const response = JSON.parse((result as { content: { text: string }[] }).content[0]!.text);
      expect(response.setup.temp_dir).toEqual({ value: resolve(nextTemp), from: "user" });
      expect(JSON.parse(readFileSync(file, "utf8")).temp_dir).toBe(resolve(nextTemp));
      for (const leaf of ["cache", "workspaces", "reports"]) expect(existsSync(join(nextTemp, leaf))).toBe(true);
      expect(process.env.CDAS_TEMP_DIR).toBe(resolve(nextTemp));
      expect(process.env.TEMP).toBe(resolve(nextTemp));
      expect(process.env.TMP).toBe(resolve(nextTemp));
      expect(process.env.TMPDIR).toBe(resolve(nextTemp));
      expect(process.env.CDAS_CACHE_ROOT).toBe(join(resolve(nextTemp), "cache"));
    } finally {
      for (const key of keys) {
        const value = previous[key];
        if (value === undefined) delete process.env[key]; else process.env[key] = value;
      }
      await c.close();
      await server.close();
    }
  }, 60000);

  it("preserves separately selected cache and report roots when temp storage changes", async () => {
    const dir = tmpDir();
    const oldTemp = join(dir, "old-temp");
    const cache = join(dir, "separate-cache");
    const reports = join(dir, "separate-reports");
    const nextTemp = join(dir, "new-temp");
    const file = join(dir, "cdas-config.json");
    writeFileSync(file, JSON.stringify(baseConfig({ temp_dir: oldTemp, cache_dir: cache, reports_dir: reports })));
    const keys = ["CDAS_TEMP_DIR", "TEMP", "TMP", "TMPDIR", "CDAS_CACHE_ROOT"] as const;
    const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
    const server = createServer({ memory_dir: testTempPath(import.meta.url, "setup-mem"), source: file, temp_dir: oldTemp, cache_dir: cache, cache_root: cache, reports_dir: reports, setup: null });
    const [a, b] = InMemoryTransport.createLinkedPair();
    const c = new Client({ name: "separate-storage-test", version: "0" });
    try {
      await Promise.all([server.connect(a), c.connect(b)]);
      const result = await c.callTool({ name: "cdas_get_status", arguments: { set: { temp_dir: nextTemp } } });
      const response = JSON.parse((result as { content: { text: string }[] }).content[0]!.text);
      expect(response.setup.temp_dir.value).toBe(resolve(nextTemp));
      expect(process.env.CDAS_CACHE_ROOT).toBe(resolve(cache));
      expect(JSON.parse(readFileSync(file, "utf8"))).toMatchObject({ temp_dir: resolve(nextTemp), cache_dir: cache, reports_dir: reports });
      expect(existsSync(cache)).toBe(true);
      expect(existsSync(reports)).toBe(true);
      expect(existsSync(join(nextTemp, "workspaces"))).toBe(true);
    } finally {
      for (const key of keys) {
        const value = previous[key];
        if (value === undefined) delete process.env[key]; else process.env[key] = value;
      }
      await c.close();
      await server.close();
    }
  }, 60000);

  it("the removed use_installed option and compare_with_previous switch: an old config still loads, nothing uses them", () => {
    expect(SetupSchema.parse({ dependency_source: "use_installed" }).dependency_source).toBe("download_pinned");
    expect(effectiveSetup(SetupSchema.parse({ dependency_source: "use_installed", compare_with_previous: "off" }), {})).not.toHaveProperty("compare_with_previous");
    expect(effectiveSetup({}, {}).dependency_source).toBe("download_pinned");
    expect(setupReport({}, null, {})).not.toHaveProperty("compare_with_previous");
    expect(SETUP_INSTRUCTIONS).not.toContain("use_installed uses");
    expect(SETUP_INSTRUCTIONS).not.toContain("compare_with_previous");
    expect(SetupSchema.safeParse({ dependency_source: "bogus" }).success).toBe(false);
  });
});

