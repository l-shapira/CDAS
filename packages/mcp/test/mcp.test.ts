import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { assertDeterministic, StatusSchema } from "@cdas/core";
import { InventorySchema, ReviewContextSchema } from "@cdas/repo-intel";
import { ConfigError, loadConfig } from "../src/config.js";
import { userConfigPath, userDataRoot } from "../src/runtime-paths.js";
import { contextTool, memoryLocation } from "../src/context.js";
import { appendFileSync } from "node:fs";
import { repoOf, repoOf5, repoOf5b, repoOf6, tempDir, write } from "../../repo-intel/test/fixtures.js";
import { PlanChallengeSchema } from "@cdas/requirements";
import { build as buildStage7 } from "../../requirements/test/helpers.js";
import { WORKFLOW_CONFIG } from "../../adversary/test/workflowFixture.js";
import { WEBHOOK_CONFIG } from "../../adversary/test/webhookFixture.js";
import { TRANSPORT_APP_CONFIG } from "../../adversary/test/transportFixture.js";
import { BUFFER_CONFIG } from "../../adversary/test/bufferFixture.js";
import { TOOL_NAMES } from "../src/status.js";
import { CPP_IMAGES, ENV_DEFAULTS, planEnvironmentRecipe, type EnvResolution } from "@cdas/runner";
import { withReviewExport } from "./dede-test-context.js";

const main = fileURLToPath(new URL("../dist/main.js", import.meta.url));

// One CDAS config per test file: the intake store (Stage 9d) lives in a CDAS-owned memory_dir inside this repository's test scratch root.
const CONFIG_DIR = tempDir("mcp-config");
const CONFIG = join(CONFIG_DIR, "cdas.config.json");
writeFileSync(CONFIG, JSON.stringify({ schema: "cdas.config.v1", memory_dir: join(CONFIG_DIR, "memory") }));

async function withClient<T>(f: (c: Client) => Promise<T>): Promise<T> {
  const client = new Client({ name: "t", version: "0" });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: [main, "--config", CONFIG],
    // The SDK's default environment omits CDAS_* and redirected temp paths.
    // Keep child servers inside this test run and reuse its Docker readiness result.
    env: Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
  }));
  try { return await f(client); } finally { await client.close(); }
}

const text = (res: unknown): string => ((res as { content: { text: string }[] }).content)[0]!.text;
const stableDiscovery = (raw: string): string => {
  const ephemeralKeys = new Set(["export_path", "export_digest", "observed_at", "review_id"]);
  const scrub = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(scrub);
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        if (ephemeralKeys.has(k)) out[k] = "<ephemeral>";
        else if (k === "dede_export" && val && typeof val === "object") {
          const de = { ...(val as Record<string, unknown>) };
          if ("path" in de) de.path = "<ephemeral>";
          if ("digest" in de) de.digest = "<ephemeral>";
          out[k] = scrub(de);
        } else {
          out[k] = scrub(val);
        }
      }
      return out;
    }
    return v;
  };
  return JSON.stringify(scrub(JSON.parse(raw)));
};

// Present but refused (asks for a network): since 2026-10-31 a MISSING .cdas/sandbox.json falls back to the CDAS default sandbox and runs.
const UNUSABLE_SANDBOX = JSON.stringify({ schema: "cdas.sandbox_config.v1", network: "bridge" });

it("T15 exposes production toolchain operations through MCP", async () => {
  await withClient(async (client) => {
    const tools = await client.listTools();
    expect(tools.tools.some((t) => t.name === "cdas_toolchain")).toBe(true);
    const response = await client.callTool({ name: "cdas_toolchain", arguments: { operation: "baseline" } });
    expect(response.isError).not.toBe(true);
    expect(JSON.parse(text(response)).value.some((t: { name: string }) => t.name === "Node.js")).toBe(true);
    const unavailable = await client.callTool({ name: "cdas_toolchain", arguments: { operation: "install", component_id: "node-26.12.1", version: "0.0.0" } });
    expect(unavailable.isError).toBe(true);
    expect(JSON.parse(text(unavailable)).error.code).toBe("TOOLCHAIN_VERSION_UNAVAILABLE");
  });
}, 60000);

/** Stage 9d intake: capture + report, then the unsigned acknowledgment bound to the digest; returns the submission id. */
async function submitted(root: string): Promise<string> {
  return withClient(async (c) => {
    const r = JSON.parse(text(await c.callTool({ name: "cdas_submission_report", arguments: { root } }))) as { submission_id: string; report_digest: string };
    const ack = await c.callTool({ name: "cdas_acknowledge_submission", arguments: { submission_id: r.submission_id, report_digest: r.report_digest } });
    if ((ack as { isError?: boolean }).isError) throw new Error(text(ack));
    return r.submission_id;
  });
}

describe("MCP stdio smoke", () => {
  it("cdas_get_status works and both status and MCP listing match the canonical tool list", async () => {
    const t = await assertDeterministic(() => withClient(async (c) => {
      const tools = await c.listTools();
      expect(tools.tools.map((x) => x.name)).toEqual([...TOOL_NAMES]);
      return text(await c.callTool({ name: "cdas_get_status", arguments: {} }));
    }));
    const status = StatusSchema.parse(JSON.parse(t));
    expect(status.deterministic_only).toBe(true);
    expect(status.stage).toBe(14);
    expect(status.tools).toEqual([...TOOL_NAMES]);
  }, 30000);

  it("cdas_inventory returns a schema-valid, deterministic inventory and executes nothing", async () => {
    const root = repoOf("node-express");
    const t = await assertDeterministic(() => withClient(async (c) => stableDiscovery(text(await c.callTool({ name: "cdas_inventory", arguments: { root } })))));
    const inv = InventorySchema.parse(JSON.parse(t));
    expect(inv.endpoints.length).toBe(12);
    expect(inv.gate.complete_endpoint_verification).toBe(false);
    expect(inv.binding.cdas_policy.source).toBe("builtin:cdas.policy.v1");
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
  }, 60000);

  it("cdas_environment_plan returns a binding-backed Stage 15a resolution without executing repository code", async () => {
    const root = repoOf("node-express", { ".python-version": "3.12.15\n", "pyproject.toml": "[project]\nname='bound-python'\nversion='1.0.0'\nrequires-python='>=3.12'\n" });
    const response = await withClient((c) => c.callTool({ name: "cdas_environment_plan", arguments: { root } }));
    expect(response.isError, text(response)).not.toBe(true);
    const body = JSON.parse(text(response)) as { resolution: { schema: string; units: { ecosystem: string; components: { name: string; status: string; version: string | null }[] }[] }; binding: { hash: string } };
    expect(body.resolution.schema).toBe("cdas.env_resolution.v2");
    expect(body.resolution.units.find((u) => u.ecosystem === "python")?.components.find((c) => c.name === "python")).toMatchObject({ status: "RESOLVED", version: "3.12.15" });
    expect(body.binding.hash).toMatch(/^[0-9a-f]{64}$/);
  }, 60000);

  it("cdas_environment_plan resolves a C++ project with no external dependencies to the approved GCC, Clang 19 and CMake environment", async () => {
    const root = repoOf5b("cpp-minimal");
    const response = await withClient((c) => c.callTool({ name: "cdas_environment_plan", arguments: { root } }));
    expect(response.isError).not.toBe(true);
    const body = JSON.parse(text(response)) as { resolution: EnvResolution };
    const unit = body.resolution.units.find((u) => u.ecosystem === "cmake");
    const version = (name: string) => unit?.components.find((x) => x.name === name)?.version;
    expect(version("cmake")).toBe(ENV_DEFAULTS.cmake.version);
    expect(version("gcc")).toBe(ENV_DEFAULTS.gcc.version);
    expect(version("clang")).toBe(ENV_DEFAULTS.clang.version);
    expect(unit?.components.some((x) => x.name === "cxx-standard")).toBe(true);
    const planned = planEnvironmentRecipe(body.resolution, (p) => { try { return readFileSync(join(root, p), "utf8"); } catch { return null; } });
    expect(planned.status).toBe("READY_FOR_FETCH");
    expect(planned.recipe?.baseImage.reference).toBe(CPP_IMAGES[0]!.image);
    expect(planned.recipe?.debianPackages).toEqual([]);
    const cmake = ENV_DEFAULTS.cmake.artifacts["linux-x86_64"];
    expect(planned.recipe?.archives.find((a) => a.id === "cmake-3.31.12-linux-x86_64")).toMatchObject({ digest: cmake.digest, algorithm: "sha256" });
    expect(planned.recipe?.archives.find((a) => a.id === ENV_DEFAULTS.clang.id)).toMatchObject({ digest: ENV_DEFAULTS.clang.digest, algorithm: ENV_DEFAULTS.clang.algorithm });
  }, 60000);

  it("cdas_environment_plan on a C++ project that declares external libraries retains unresolved native providers without demanding a D6 lock", async () => {
    const root = repoOf5b("cpp-service");
    const response = await withClient((c) => c.callTool({ name: "cdas_environment_plan", arguments: { root } }));
    expect(response.isError).not.toBe(true);
    const body = JSON.parse(text(response)) as { resolution: EnvResolution; discovery_evidence: { unresolved_requirements: unknown[] } };
    expect(body.resolution.units[0]?.dependencies.status).toBe("DEDE_INTEGRITY_REQUIRED");
    expect(body.discovery_evidence.unresolved_requirements).toContainEqual(expect.objectContaining({ reason: expect.stringContaining("Crow"), disposition: "unresolved" }));
    const planned = planEnvironmentRecipe(body.resolution, (p) => { try { return readFileSync(join(root, p), "utf8"); } catch { return null; } });
    expect(planned.status).toBe("READY_FOR_FETCH");
    expect(planned.blockers.find((b) => b.code === "DEPENDENCY_INTEGRITY_MISSING")).toBeUndefined();
  }, 60000);

  it("cdas_inventory reports C# endpoints, interop and CDAS rule results from the syntax-only helper; executes nothing", async () => {
    const root = repoOf5("csharp-aspnet");
    const t = await withClient(async (c) => text(await c.callTool({ name: "cdas_inventory", arguments: { root } })));
    const inv = InventorySchema.parse(JSON.parse(t));
    expect(inv.cdas.csharp).toMatchObject({ mode: "SYNTAX_ONLY", helper: "cdas.roslyn-syntax@1" });
    expect(inv.endpoints.filter((e) => e.language === "csharp").length).toBe(25);
    expect(inv.csharp!.rules.filter((r) => r.status === "FAIL").length).toBe(10);
    expect(inv.gate.complete_endpoint_verification).toBe(false);
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
    expect(existsSync(join(root, "src", "Api", "SHOULD_NEVER_RUN"))).toBe(false);
  }, 90000);

  it("cdas_build and cdas_test stop before executing a project with missing locked dependency evidence", async () => {
    const root = repoOf5("csharp-aspnet");
    await withClient(async (c) => {
      for (const command of ["build", "test"] as const) {
        const r = await c.callTool({ name: `cdas_${command}`, arguments: { root } }, undefined, { timeout: 900000 });
        expect(r.isError).toBe(true);
        const j = JSON.parse(text(r)) as { schema: string; action: string; status: string; commands: unknown[]; reasons: string[] };
        expect(j).toMatchObject({ schema: "cdas.environment_execution_result.v1", action: command, status: "AWAITING_APPROVAL", commands: [] });
        // The wrapper may append a report link, but no sweep runs before approval.
        expect(JSON.stringify(r.content)).not.toContain("Other CDAS tests in this run");
        expect(j.reasons.length).toBeGreaterThan(0);
      }
      const bad = await c.callTool({ name: "cdas_build", arguments: { root: "relative/path" } });
      expect(bad.isError).toBe(true);
      expect(JSON.parse(text(bad))).toMatchObject({ schema: "cdas.environment_execution_result.v1", status: "BLOCKED" });
    });
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
    expect(existsSync(join(root, "src", "Api", "SHOULD_NEVER_RUN"))).toBe(false);
    expect(existsSync(join(root, "src", "Api", "obj"))).toBe(false);
  }, 1900000);

  it("cdas_trace_dataflow and cdas_get_attack_graph are deterministic, filterable, read-only", async () => {
    const root = repoOf6("node-flow");
    const trace = await assertDeterministic(() => withClient(async (c) => stableDiscovery(text(await c.callTool({ name: "cdas_trace_dataflow", arguments: { root } })))));
    type View = { schema: string; scope: string; shown: { flows: number; of: number }; repository_wide: { summary: unknown; gate: { clean: boolean; blockers: string[] } };
      dataflow: { schema: string; mode: string; flows: { origins: unknown[] }[]; rules: { status: string; origin_class: string }[]; summary: { flows: number; origins: number; rule_fail: number }; gate: { clean: boolean; blockers: string[] } } };
    const r = JSON.parse(trace) as View;
    expect(r.scope).toBe("WHOLE_REPOSITORY");
    expect(r.dataflow.summary).toEqual(r.repository_wide.summary);
    expect(r.dataflow.gate).toEqual(r.repository_wide.gate);
    expect(r.schema).toBe("cdas.trace_dataflow_result.v1");
    expect(r.dataflow).toMatchObject({ schema: "cdas.dataflow.v1", mode: "SYNTAX_ONLY" });
    expect(r.dataflow.gate.clean).toBe(false);
    await withClient(async (c) => {
      const f = JSON.parse(text(await c.callTool({ name: "cdas_trace_dataflow", arguments: { root, verdict: "MISSING" } }))) as typeof r;
      expect(f.shown.of).toBe(r.shown.of);
      // the view's summary and gate describe the view; the repository-wide assessment is separate and unchanged
      expect(f.scope).toBe("FILTERED_VIEW");
      expect(f.repository_wide).toEqual(r.repository_wide);
      expect(f.dataflow.summary.flows).toBe(f.dataflow.flows.length);
      expect(f.dataflow.summary.origins).toBe(f.dataflow.flows.reduce((n, x) => n + x.origins.length, 0));
      expect(f.dataflow.summary.flows).toBeLessThan(r.dataflow.summary.flows);
      expect(f.dataflow.summary.rule_fail).toBe(f.dataflow.rules.filter((x) => x.status === "FAIL" && x.origin_class === "production").length);
      expect(f.dataflow.gate.blockers.filter((b) => b.startsWith("RULE_")).length).toBe(f.dataflow.rules.filter((x) => x.origin_class === "production").length);
      const g = JSON.parse(text(await c.callTool({ name: "cdas_get_attack_graph", arguments: { root } }))) as { schema: string; paths: unknown[]; limits: string[] };
      expect(g.schema).toBe("cdas.attack_graph.v1");
      expect(g.paths.length).toBeGreaterThan(0);
      expect(g.limits).toContain("NOT_PERFORMED:node.dataflow.third-party");
      const bad = await c.callTool({ name: "cdas_trace_dataflow", arguments: { root: "relative/path" } });
      expect(bad.isError).toBe(true);
      expect(text(bad)).toMatch(/^INVALID_ARGUMENT/);
    });
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
  }, 90000);

  it("cdas_inventory refuses explicitly (isError) instead of returning a partial result", async () => {
    const root = repoOf("node-express");
    const cfg = join(root, ".git", "config");
    writeFileSync(cfg, `${readFileSync(cfg, "utf8")}[core]\n\tfsmonitor = evil\n`);
    await withClient(async (c) => {
      const resp = await c.callTool({ name: "cdas_inventory", arguments: { root } });
      expect(resp.isError).not.toBe(true);
      const inv = JSON.parse(text(resp)) as { schema: string; files: { total: number } };
      expect(inv.schema).toBe("cdas.inventory.v1");
      expect(inv.files.total).toBeGreaterThan(0);
      const rel = await c.callTool({ name: "cdas_inventory", arguments: { root: "relative/path" } });
      expect(rel.isError).toBe(true);
      expect(text(rel)).toMatch(/^INVALID_ARGUMENT/);
    });
  }, 60000);

  it("cdas_get_context returns a schema-valid, deterministic Review Context Envelope, read-only", async () => {
    const root = repoOf("node-express");
    appendFileSync(join(root, "src/routes/orders.ts"), "export const TOUCHED = 1;\n");
    const t = await assertDeterministic(() => withClient(async (c) => stableDiscovery(text(await c.callTool({ name: "cdas_get_context", arguments: { root } })))));
    const r = JSON.parse(t) as { schema: string; digest: string; envelope: unknown; freshness: { status: string } };
    expect(r.schema).toBe("cdas.get_context_result.v1");
    const e = ReviewContextSchema.parse(r.envelope);
    expect(r.digest).toBe(e.digest);
    expect(e.diff.files.map((f) => f.path)).toEqual(["src/routes/orders.ts"]);
    expect(e.changed_symbols.length).toBeGreaterThan(0);
    expect(e.authority).toMatch(/^NONE/);
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
  }, 90000);

  it("memory location uses explicit config or the per-user data root, independent of launch directory", () => {
    expect(memoryLocation("/cfg/mem")).toEqual({ dir: "/cfg/mem", source: "config" });
    expect(memoryLocation(undefined)).toEqual({ dir: join(userDataRoot(), "memory"), source: "user-default" });
  });
  it("config file: explicit paths beat per-user config; missing per-user config uses defaults; bad explicit config fails", () => {
    const file = (o: unknown) => () => JSON.stringify(o);
    const ok = { schema: "cdas.config.v1", memory_dir: resolve("/mem") };
    const abs = resolve("/etc/cdas.json");
    expect(loadConfig(["--config", abs], {}, file(ok))).toMatchObject({
      memory_dir: resolve("/mem"), source: abs, temp_dir: join(userDataRoot(), "temp"), scratch_dir: join(userDataRoot(), "temp", "workspaces"),
    });
    expect(loadConfig([], { CDAS_CONFIG: abs }, file(ok)).memory_dir).toBe(resolve("/mem"));
    const other = resolve("/etc/other.json");
    expect(loadConfig(["--config", other], { CDAS_CONFIG: abs }, (p) => (p === other ? JSON.stringify(ok) : "{}")).source).toBe(other);
    const perUserRoot = tempDir("mcp-config-home");
    const perUserEnv = { APPDATA: join(perUserRoot, "roaming"), LOCALAPPDATA: join(perUserRoot, "local"), XDG_CONFIG_HOME: join(perUserRoot, "config"), XDG_DATA_HOME: join(perUserRoot, "data"), HOME: perUserRoot };
    const perUserPath = userConfigPath(perUserEnv, process.platform);
    expect(loadConfig([], perUserEnv, (p) => { if (p !== perUserPath) throw new Error("unexpected config path"); throw new Error("ENOENT"); })).toMatchObject({
      source: perUserPath, memory_dir: join(userDataRoot(perUserEnv), "memory"), temp_dir: join(userDataRoot(perUserEnv), "temp"),
    });
    mkdirSync(dirname(perUserPath), { recursive: true });
    writeFileSync(perUserPath, JSON.stringify(ok));
    expect(loadConfig([], perUserEnv).source).toBe(perUserPath);
    expect(loadConfig(["--config", abs], perUserEnv, file(ok)).source).toBe(abs);
    for (const [argv, read] of [
      [["--config"], file(ok)],
      [["--config", "rel.json"], file(ok)],
      [["--config", abs], () => { throw new Error("ENOENT"); }],
      [["--config", abs], () => "{not json"],
      [["--config", abs], file({ schema: "cdas.config.v1", memory_dir: "relative" })],
      [["--config", abs], file({ schema: "cdas.config.v1", memory_dir: resolve("/m"), extra: 1 })],
      [["--config", abs], file({ schema: "other", memory_dir: resolve("/m") })],
    ] as [string[], () => string][]) expect(() => loadConfig(argv, {}, read)).toThrow(ConfigError);
  });
  it("memory isolation through the tool: a store inside the reviewed repo is refused with the config remedy; a relative one is refused", async () => {
    const root = repoOf("node-express");
    const bad = await withReviewExport(root, () => contextTool({ root }, join(root, ".cdas-memory")));
    expect(bad).toMatchObject({ ok: false });
    expect(bad.text).toMatch(/refusing to place CDAS memory inside the reviewed repository/);
    expect(bad.text).toMatch(/CDAS config file/);
    expect((await withReviewExport(root, () => contextTool({ root }, "relative/mem"))).text).toMatch(/must be absolute/);
  }, 60000);
  it("CDAS can review its own repository when the store is configured outside it; the result states the store source", async () => {
    const cdasRoot = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
    const mem = join(repoOf("node-express"), "..", "self-mem-" + Date.now());
    // Other tests write under temp/ and reports/ of this repository while this one runs; those folders are not the code under review (tofix A9).
    const r = await withReviewExport(cdasRoot, () => contextTool({ root: cdasRoot, deny: ["temp/", "reports/"] }, mem), ["temp/", "reports/"]);
    expect(r.ok, r.ok ? "" : r.text).toBe(true);
    expect((JSON.parse(r.text) as { memory_store: unknown }).memory_store).toEqual({ dir: mem, source: "config" });
  }, 360000);
  it("cdas_get_context reports UNCHANGED/CHANGED against a previous digest and refuses bad arguments explicitly", async () => {
    const root = repoOf("node-express");
    const mem = join(root, "..", "mem-" + Date.now());
    const a = await withReviewExport(root, () => contextTool({ root }, mem));
    expect(a.ok).toBe(true);
    const digest = (JSON.parse(a.text) as { digest: string }).digest;
    const same = JSON.parse((await withReviewExport(root, () => contextTool({ root, previous_digest: digest }, mem))).text) as { freshness: { previous: { status: string } } };
    expect(same.freshness.previous.status).toBe("UNCHANGED");
    appendFileSync(join(root, "src/app.ts"), "// change\n");
    const changed = JSON.parse((await withReviewExport(root, () => contextTool({ root, previous_digest: digest }, mem))).text) as { freshness: { previous: { status: string } } };
    expect(changed.freshness.previous.status).toBe("CHANGED");
    expect(await withReviewExport(root, () => contextTool({ root: "rel" }, mem))).toMatchObject({ ok: false });
    expect((await withReviewExport(root, () => contextTool({ root, mode: "revision_pair", base: "HEAD" }, mem))).text).toMatch(/^INVALID_ARGUMENT/);
    expect((await withReviewExport(root, () => contextTool({ root, mode: "revision_pair", base: "--output=x", head: "HEAD" }, mem))).text).toMatch(/^INVALID_ARGUMENT/);
    expect((await withReviewExport(root, () => contextTool({ root, mode: "working_tree", head: "HEAD" }, mem))).text).toMatch(/^INVALID_ARGUMENT/);
  }, 90000);
  it("non-Git directory: working_tree analysis works with an explicit baseline/dirty statement; revision_pair is CDAS_REVISION_PAIR_REQUIRES_GIT", async () => {
    const root = tempDir("mcp-plain");
    write(root, { "src/a.ts": "export function a(): number { return 1; }\n", "package.json": "{}\n" });
    const mem = join(root, "..", "mem-nongit-" + Date.now());
    const ok = await withReviewExport(root, () => contextTool({ root }, mem));
    expect(ok.ok).toBe(true);
    const r = JSON.parse(ok.text) as { freshness: { status: string; baseline: { status: string; reason: string }; previous: null }; envelope: { source: { dirty: boolean | null; repo: { vcs: string } } } };
    expect(r.freshness.status).toBe("CURRENT");
    expect(r.freshness.baseline.status).toBe("UNAVAILABLE");
    expect(r.freshness.baseline.reason).toMatch(/no Git metadata/);
    expect(r.envelope.source.dirty).toBeNull();
    expect(r.envelope.source.repo.vcs).toBe("none");
    const pair = await withReviewExport(root, () => contextTool({ root, mode: "revision_pair", base: "HEAD", head: "HEAD" }, mem));
    expect(pair.ok).toBe(false);
    expect(pair.text).toMatch(/^CDAS_REVISION_PAIR_REQUIRES_GIT:/);
    expect(pair.text).not.toMatch(/^INVALID_ARGUMENT/);
    // Git control: the same request is an ordinary success.
    const git = repoOf("node-express");
    expect((await withReviewExport(git, () => contextTool({ root: git, mode: "revision_pair", base: "HEAD", head: "HEAD" }, join(git, "..", "mem-git-" + Date.now())))).ok).toBe(true);
  }, 90000);
});

describe("MCP cdas_challenge_plan (Stage 7)", () => {
  it("is deterministic, schema-valid, read-only and executes nothing", async () => {
    const b = buildStage7();
    const t = await assertDeterministic(() => withClient(async (c) => stableDiscovery(text(await c.callTool({ name: "cdas_challenge_plan", arguments: { root: b.root } })))));
    const r = PlanChallengeSchema.parse(JSON.parse(t));
    expect(r.readiness.verdict).toBe("READY");
    expect(r.inputs.requirements.status).toBe("VALID");
    expect(r.inputs.plan.status).toBe("VALID");
    expect(r.outcome_deltas.every((d) => d.observed.status === "NOT_PERFORMED")).toBe(true);
    expect(r.execution).toMatch(/^NONE/);
    expect(r.authority).toMatch(/^NONE/);
    expect(existsSync(join(b.root, "SHOULD_NEVER_RUN"))).toBe(false);
  }, 90000);

  it("absent artifacts are NOT_READY with every plan rule NOT_PERFORMED", async () => {
    const b = buildStage7({ omitRequirements: true, omitPlan: true });
    const r = PlanChallengeSchema.parse(JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_challenge_plan", arguments: { root: b.root } })))));
    expect(r.readiness.verdict).toBe("NOT_READY");
    expect(r.plan_rules.every((x) => x.status === "NOT_PERFORMED")).toBe(true);
  }, 60000);

  it("rejects a relative root, a missing root and an unbound plan_path explicitly", async () => {
    await withClient(async (c) => {
      const rel = await c.callTool({ name: "cdas_challenge_plan", arguments: { root: "relative/path" } });
      expect((rel as { isError?: boolean }).isError).toBe(true);
      expect(text(rel)).toContain("INVALID_ARGUMENT");
      const missing = await c.callTool({ name: "cdas_challenge_plan", arguments: { root: join(resolve("."), "does-not-exist-stage7") } });
      expect((missing as { isError?: boolean }).isError).toBe(true);
    });
    const b = buildStage7({ omitPlan: true });
    const r = PlanChallengeSchema.parse(JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_challenge_plan", arguments: { root: b.root, plan_path: "plans/nope.json" } })))));
    expect(r.inputs.plan.status).toBe("BLOCKED");
    expect(r.inputs.plan.errors[0]!.code).toBe("NOT_BOUND");
    expect(r.readiness.verdict).toBe("NOT_READY");
  }, 90000);
});

describe("cdas_sandbox_status (Stage 8a)", () => {
  it("reports UNAVAILABLE when no .cdas/sandbox.json exists, and refuses weakening fields; executes nothing", async ({ signal }) => {
    const none = tempDir("sb-none");
    write(none, { "src/a.js": "export const a = 1;\n" });
    const a = JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_sandbox_status", arguments: { root: none } }, undefined, { timeout: 300000, signal })))) as
      { schema: string; status: string; config: { status: string }; probe: unknown; reasons: string[]; note: string };
    expect(a.schema).toBe("cdas.sandbox_status.v1");
    expect(a.config.status).toBe("MISSING");
    // No .cdas/sandbox.json is not broken: the CDAS default sandbox is probed instead (AVAILABLE when Docker works, UNAVAILABLE with a stated reason when it does not).
    if (a.status === "AVAILABLE") {
      expect(a.probe).not.toBeNull();
      expect(a.note).toContain("SANDBOX_DEFAULTED");
    } else {
      expect(a.reasons[0]).toContain("CONTAINMENT_UNAVAILABLE");
    }

    const weak = tempDir("sb-weak");
    write(weak, { ".cdas/sandbox.json": JSON.stringify({ schema: "cdas.sandbox_config.v1", network: "bridge", privileged: true }) });
    const w = JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_sandbox_status", arguments: { root: weak } }, undefined, { timeout: 300000, signal })))) as { status: string; config: { status: string } };
    expect(w.status).toBe("UNAVAILABLE");
    expect(w.config.status).toBe("UNSUPPORTED");
  }, 660000);

  it("rejects a relative root explicitly", async () => {
    const r = await withClient((c) => c.callTool({ name: "cdas_sandbox_status", arguments: { root: "rel" } }));
    expect((r as { isError?: boolean }).isError).toBe(true);
  }, 30000);
});

describe("adversary tools (Stage 8b): declared requests only, no route around the sandbox", () => {
  it("cdas_mutate_request generates deterministic cases from the bound declaration without executing anything", async () => {
    const root = tempDir("adv-mcp");
    write(root, {
      "server.js": "require('http').createServer((q,s)=>s.end('{}')).listen(Number(process.env.PORT),'127.0.0.1');\n",
      ".cdas/adversary.json": JSON.stringify({
        schema: "cdas.adversary_config.v1",
        target: { start: ["node", "server.js"], port: 3999 },
        principals: { u: { kind: "user", headers: { authorization: "Bearer test-only" } } },
        requests: [{ id: "make", method: "POST", path: "/things", principal: "u", effect: "write", body: { n: 1 }, fields: [{ pointer: "/n", type: "integer", min: 0, max: 10 }] }],
      }),
    });
    const call = async () => JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_mutate_request", arguments: { root } })))) as
      { schema: string; config: { status: string; bound: boolean }; cases: { case_id: string; wire: { header_names: string[] }[] }[]; cases_hash: string };
    const a = await call(), b = await call();
    expect(a.schema).toBe("cdas.adversary_cases.v1");
    expect(a.config).toMatchObject({ status: "CONFIGURED", bound: true });
    expect(a.cases.map((c) => c.case_id)).toContain("BOUNDS:make:body/n:above_max");
    expect(a.cases_hash).toBe(b.cases_hash);
    expect(JSON.stringify(a)).not.toContain("test-only");
  }, 60000);

  it("cdas_test_contract and cdas_replay_request fail closed with a refused .cdas/sandbox.json (no execution, no host fallback)", async () => {
    const root = tempDir("adv-mcp2");
    write(root, {
      "server.js": "throw new Error('must never run');\n", ".cdas/sandbox.json": UNUSABLE_SANDBOX,
      ".cdas/adversary.json": JSON.stringify({
        schema: "cdas.adversary_config.v1",
        target: { start: ["node", "server.js"], port: 3998 },
        principals: { u: { kind: "user" } },
        requests: [{ id: "ping", method: "GET", path: "/ping", principal: "u", effect: "read" }],
      }),
    });
    const sid = await submitted(root);
    for (const [name, args] of [["cdas_test_contract", { root }], ["cdas_replay_request", { root, case_ids: ["BASELINE:ping:baseline"] }]] as const) {
      const r = JSON.parse(await withClient(async (c) => text(await c.callTool({ name, arguments: { ...args, submission_id: sid } })))) as
        { schema: string; status: string; containment: string; reasons: string[]; cases: { verdict: string }[] };
      expect(r.schema).toBe("cdas.adversary_result.v1");
      expect(r.status).toBe("NOT_PERFORMED");
      expect(r.containment).toBe("NOT_EXECUTED");
      expect(r.reasons[0]).toContain("CONTAINMENT_UNAVAILABLE");
      expect(r.cases.every((c) => c.verdict === "NOT_PERFORMED")).toBe(true);
    }
  }, 60000);

  it("cdas_run_adversarial (Stage 8c) fails closed with a refused .cdas/sandbox.json and still reports every linked outcome as NOT_PERFORMED", async () => {
    const root = tempDir("adv-mcp3");
    write(root, {
      "server.js": "throw new Error('must never run');\n", ".cdas/sandbox.json": UNUSABLE_SANDBOX,
      ".cdas/adversary.json": JSON.stringify({
        schema: "cdas.adversary_config.v1",
        target: { start: ["node", "server.js"], port: 3997 },
        principals: { u: { kind: "user" } },
        requests: [{ id: "ping", method: "GET", path: "/ping", principal: "u", effect: "read", outcome_id: "OUT-PING" }],
      }),
      ".cdas/requirements.json": JSON.stringify({
        schema: "cdas.requirements_file.v1", requirements_version: 1,
        requirements: [{ id: "REQ-1", title: "Ping", kind: "FUNCTIONAL", statement: "Ping answers.", mandatory: true, criticality: "major", depends_on: [] }],
        use_cases: [], acceptance_criteria: [], links: [],
        outcomes: [{
          schema: "cdas.expected_outcome.v1", outcome_id: "OUT-PING", requirement_ids: ["REQ-1"], actor: "caller", trigger: { kind: "http", method: "GET", route: "/ping" },
          oracle_classes: ["RESPONSE"], expected: [{ type: "status_equals", args: { status: 200 } }], mandatory: true, criticality: "major",
        }],
      }),
    });
    const r = JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_run_adversarial", arguments: { root, families: ["BASELINE", "MAGNITUDE"], submission_id: await submitted(root) } })))) as
      { schema: string; status: string; containment: string; admissible: boolean; reasons: string[]; envelopes: { status: string };
        observed_outcomes: { requirements: { status: string }; deltas: { outcome_id: string; status: string; observed: { status: string; reason: string } }[] } };
    expect(r.schema).toBe("cdas.adversary_result.v1");
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.containment).toBe("NOT_EXECUTED");
    expect(r.admissible).toBe(false);
    expect(r.reasons[0]).toContain("CONTAINMENT_UNAVAILABLE");
    expect(r.envelopes.status).toBe("ABSENT");
    expect(r.observed_outcomes.requirements.status).toBe("VALID");
    expect(r.observed_outcomes.deltas).toHaveLength(1);
    expect(r.observed_outcomes.deltas[0]).toMatchObject({ outcome_id: "OUT-PING", status: "NOT_PERFORMED", observed: { status: "NOT_PERFORMED" } });
  }, 60000);

  it("rejects relative roots and has no input that could carry a request, URL or sandbox setting", async () => {
    const r = await withClient((c) => c.callTool({ name: "cdas_test_contract", arguments: { root: "rel", submission_id: "S-000001" } }));
    expect((r as { isError?: boolean }).isError).toBe(true);
    const tools = await withClient((c) => c.listTools());
    for (const n of ["cdas_mutate_request", "cdas_replay_request", "cdas_test_contract", "cdas_run_adversarial", "cdas_test_authorization", "cdas_test_workflow", "cdas_test_concurrency",
      "cdas_endpoint_coverage", "cdas_test_webhooks", "cdas_test_transport", "cdas_test_buffer"]) {
      const t = tools.tools.find((x) => x.name === n)!;
      expect(Object.keys((t.inputSchema as { properties: Record<string, unknown> }).properties).sort().join()).toMatch(n === "cdas_mutate_request" ? /^deny,families,request_ids,root$/
        // Stage 16a: cdas_run_adversarial adds two booleans (OWASP on/off, approve the pinned scanner downloads); neither can carry a request, URL or sandbox setting.
        : n === "cdas_run_adversarial" ? /^approve_download,deny,families,owasp,request_ids,root,submission_id$/ : /^(case_ids,deny,root|deny,request_ids,root|deny,families,request_ids,root|base_rev,base_root,deny,request_ids,root),submission_id$/);
    }
  }, 30000);

  it("Stage 9d step 4: the CRASH family is not reachable through MCP before its own tool exists", async () => {
    const tools = await withClient((c) => c.listTools());
    for (const n of ["cdas_mutate_request", "cdas_run_adversarial"]) {
      const fam = (tools.tools.find((x) => x.name === n)!.inputSchema as { properties: { families: { items: { enum: string[] } } } }).properties.families.items.enum;
      expect(fam, n).toContain("BUFFER");
      expect(fam, n).not.toContain("CRASH");
    }
    const r = await withClient((c) => c.callTool({ name: "cdas_mutate_request", arguments: { root: tempDir("crash-mcp"), families: ["CRASH"] } }));
    expect((r as { isError?: boolean }).isError).toBe(true);
  }, 30000);

  it("cdas_test_workflow and cdas_test_concurrency (Stage 9b) validate input and fail closed with a refused .cdas/sandbox.json, generating only their own families", async () => {
    const root = tempDir("adv-mcp9b");
    write(root, { "server.js": "throw new Error('must never run');\n", ".cdas/sandbox.json": UNUSABLE_SANDBOX, ".cdas/adversary.json": JSON.stringify(WORKFLOW_CONFIG) });
    const sid = await submitted(root);
    const expected: Record<string, string[]> = { cdas_test_workflow: ["BASELINE", "COLLISION", "REUSE", "SEQUENCE", "WORKFLOW"], cdas_test_concurrency: ["BASELINE", "RACE"] };
    for (const name of ["cdas_test_workflow", "cdas_test_concurrency"]) {
      const rel = await withClient((c) => c.callTool({ name, arguments: { root: "rel", submission_id: "S-000001" } }));
      expect((rel as { isError?: boolean }).isError).toBe(true);
      expect(text(rel)).toMatch(/^INVALID_ARGUMENT: /);
      // An undeclared `families` argument is stripped by the input schema: it cannot widen the tool's fixed family set.
      const r = JSON.parse(await withClient(async (c) => text(await c.callTool({ name, arguments: { root, families: ["IDENTITY", "MAGNITUDE"], submission_id: sid } })))) as
        { schema: string; status: string; containment: string; admissible: boolean; reasons: string[]; cases: { case_id: string; verdict: string }[] };
      expect(r.schema).toBe("cdas.adversary_result.v1");
      expect(r.status).toBe("NOT_PERFORMED");
      expect(r.containment).toBe("NOT_EXECUTED");
      expect(r.admissible).toBe(false);
      expect(r.reasons[0]).toContain("CONTAINMENT_UNAVAILABLE");
      expect(r.cases.length).toBeGreaterThan(0);
      expect(r.cases.every((x) => x.verdict === "NOT_PERFORMED")).toBe(true);
      expect([...new Set(r.cases.map((x) => x.case_id.split(":")[0]!))].sort()).toEqual(expected[name]);
    }
  }, 180000);

  it("Stage 9c tools validate input and fail closed with a refused .cdas/sandbox.json, generating only their own family", async () => {
    const cases: [string, unknown, string][] = [["cdas_test_webhooks", WEBHOOK_CONFIG, "WEBHOOK"], ["cdas_test_transport", TRANSPORT_APP_CONFIG, "TRANSPORT"], ["cdas_test_buffer", BUFFER_CONFIG, "BUFFER"]];
    for (const [name, cfg, family] of cases) {
      const rel = await withClient((c) => c.callTool({ name, arguments: { root: "rel", submission_id: "S-000001" } }));
      expect(text(rel)).toMatch(/^INVALID_ARGUMENT: /);
      const root = tempDir(`adv-mcp9c-${family.toLowerCase()}`);
      write(root, { "server.js": "throw new Error('must never run');\n", ".cdas/sandbox.json": UNUSABLE_SANDBOX, ".cdas/adversary.json": JSON.stringify(cfg) });
      const out = JSON.parse(await withClient(async (c) => text(await c.callTool({ name, arguments: { root, families: ["IDENTITY"], submission_id: await submitted(root) } })))) as Record<string, unknown>;
      const r = (name === "cdas_test_webhooks" ? out : out.result) as { status: string; containment: string; admissible: boolean; reasons: string[]; cases: { case_id: string; verdict: string }[] };
      expect(r.status).toBe("NOT_PERFORMED");
      expect(r.containment).toBe("NOT_EXECUTED");
      expect(r.admissible).toBe(false);
      expect(r.reasons[0]).toContain("CONTAINMENT_UNAVAILABLE");
      expect(r.cases.length, name).toBeGreaterThan(0);
      expect(r.cases.every((x) => x.verdict === "NOT_PERFORMED")).toBe(true);
      expect([...new Set(r.cases.map((x) => x.case_id.split(":")[0]!))].sort(), name).toEqual(["BASELINE", family]);
      if (name !== "cdas_test_webhooks") {
        const b = out as { schema: string; family: string; same_files: boolean; static: { schema: string; findings: { family: string }[]; rule_summary: { family: string }[] } };
        expect([b.schema, b.family, b.same_files, b.static.schema]).toEqual(["cdas.boundary_family_run.v1", family, true, "cdas.boundary_rules.v1"]);
        expect(b.static.rule_summary.length).toBeGreaterThan(0);
        expect(b.static.rule_summary.every((x) => x.family === family) && b.static.findings.every((x) => x.family === family)).toBe(true);
      }
    }
  }, 300000);

  it("cdas_endpoint_coverage (Stage 9c) joins one bound run and blocks the gate when nothing executed or the selection is restricted", async () => {
    const root = tempDir("adv-mcp9c-coverage");
    write(root, { "server.js": "throw new Error('must never run');\n", ".cdas/sandbox.json": UNUSABLE_SANDBOX, ".cdas/adversary.json": JSON.stringify(WEBHOOK_CONFIG) });
    const sid = await submitted(root);
    type Out = { coverage: { schema: string; gate: { complete_endpoint_verification: boolean; complete_webhook_verification: boolean; endpoint_blockers: string[] } }; result: { status: string } };
    const full = JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_endpoint_coverage", arguments: { root, submission_id: sid } })))) as Out;
    expect(full.coverage.schema).toBe("cdas.endpoint_coverage.v1");
    expect(full.result.status).toBe("NOT_PERFORMED");
    expect([full.coverage.gate.complete_endpoint_verification, full.coverage.gate.complete_webhook_verification]).toEqual([false, false]);
    expect(full.coverage.gate.endpoint_blockers.some((x) => x.startsWith("ADVERSARY_NOT_PERFORMED:"))).toBe(true);
    expect(full.coverage.gate.endpoint_blockers.some((x) => x.startsWith("SELECTION_RESTRICTED:"))).toBe(false);
    const sel = JSON.parse(await withClient(async (c) => text(await c.callTool({ name: "cdas_endpoint_coverage", arguments: { root, request_ids: [WEBHOOK_CONFIG.requests[0]!.id], submission_id: sid } })))) as Out;
    expect(sel.coverage.gate.endpoint_blockers.some((x) => x.startsWith("SELECTION_RESTRICTED:"))).toBe(true);
  }, 120000);
});

describe("intake (Stage 9d): capture, report, unsigned acknowledgment, frozen identity", () => {
  it("every sandbox tool refuses an unacknowledged or changed submission before anything runs; no intake tool can decide a gate", async () => {
    const root = tempDir("mcp-intake");
    write(root, {
      "server.js": "throw new Error('must never run');\n", ".cdas/sandbox.json": UNUSABLE_SANDBOX,
      ".cdas/adversary.json": JSON.stringify({
        schema: "cdas.adversary_config.v1", target: { start: ["node", "server.js"], port: 3996 }, principals: { u: { kind: "user" } },
        requests: [{ id: "ping", method: "GET", path: "/ping", principal: "u", effect: "read" }],
      }),
    });
    await withClient(async (c) => {
      const snap = await c.callTool({ name: "cdas_record_inception_snapshot", arguments: { root, source_dir: root } });
      expect(JSON.parse(text(snap))).toMatchObject({ status: "NOT_APPLICABLE", source: "SUPPLIED_WORKING_TREE" });
      const rep = JSON.parse(text(await c.callTool({ name: "cdas_submission_report", arguments: { root } }))) as
        { schema: string; submission_id: string; report_digest: string; report: { notice: string; head_comparison: { status: string } } };
      expect(rep.schema).toBe("cdas.submission_report_result.v1");
      expect(rep.report.notice).toMatch(/not proof of human presence/);
      expect(rep.report).not.toHaveProperty("inception_comparison");
      expect(rep.report.head_comparison).toMatchObject({ status: "NOT_PERFORMED" });
      const early = await c.callTool({ name: "cdas_test_contract", arguments: { root, submission_id: rep.submission_id } });
      expect(text(early)).toMatch(/^NOT_ACKNOWLEDGED: /);
      const wrong = await c.callTool({ name: "cdas_acknowledge_submission", arguments: { submission_id: rep.submission_id, report_digest: "0".repeat(64) } });
      expect(text(wrong)).toMatch(/^DIGEST_MISMATCH: /);
      const ack = JSON.parse(text(await c.callTool({ name: "cdas_acknowledge_submission", arguments: { submission_id: rep.submission_id, report_digest: rep.report_digest } })));
      expect(ack).toMatchObject({ kind: "UNSIGNED_INTAKE_ACKNOWLEDGMENT", schema: "cdas.intake_acknowledgment.v1" });
      const ok = JSON.parse(text(await c.callTool({ name: "cdas_test_contract", arguments: { root, submission_id: rep.submission_id } }))) as { status: string; reasons: string[] };
      expect(ok.status).toBe("NOT_PERFORMED");
      expect(ok.reasons[0]).toContain("CONTAINMENT_UNAVAILABLE");
      writeFileSync(join(root, "server.js"), "// changed after acknowledgment\n");
      for (const name of ["cdas_test_contract", "cdas_run_adversarial", "cdas_test_workflow", "cdas_test_concurrency", "cdas_test_webhooks", "cdas_test_transport", "cdas_test_buffer", "cdas_endpoint_coverage", "cdas_test_authorization", "cdas_test_crash"]) {
        const r = await c.callTool({ name, arguments: { root, submission_id: rep.submission_id } });
        expect((r as { isError?: boolean }).isError, name).toBe(true);
        expect(text(r), name).toMatch(/^(SUBMISSION_CHANGED|SUBMISSION_INVALIDATED): /);
      }
      const missing = await c.callTool({ name: "cdas_test_contract", arguments: { root } });
      expect((missing as { isError?: boolean }).isError).toBe(true);
      // Guard: the intake tools carry no decision input and no intake tool is a decision tool (Stage 14 decision tools are separate).
      const tools = (await c.listTools()).tools;
      for (const n of ["cdas_record_inception_snapshot", "cdas_submission_report", "cdas_acknowledge_submission"]) {
        const props = Object.keys((tools.find((t) => t.name === n)!.inputSchema as { properties: Record<string, unknown> }).properties);
        expect(props.some((p) => /decision|approve|gate|identity|signature|reviewer/i.test(p)), n).toBe(false);
      }
      const intakeTools = tools.filter((t) => ["cdas_record_inception_snapshot", "cdas_submission_report", "cdas_acknowledge_submission"].includes(t.name));
      expect(intakeTools.some((t) => /decide|decision|approve|gate/i.test(t.name))).toBe(false);
    });
  }, 120000);

  describe("cdas_test_offline_license (Stage 9e MCP integration)", () => {
    it("enforces path traversal, machine binding, journal persistence, rollback, key boundaries, and corruption", async () => {
      await withClient(async (c) => {
        const { generateKeyPairSync } = await import("node:crypto");
        const { deriveMachineId, signOfflineLicense } = await import("@cdas/adversary");

        const root = tempDir("mcp-stage9e");
        const cdasDir = join(root, ".cdas");
        const { mkdirSync, writeFileSync } = await import("node:fs");
        mkdirSync(cdasDir, { recursive: true });

        const keyPair = generateKeyPairSync("ed25519");
        const pubJwk = keyPair.publicKey.export({ format: "jwk" }) as { crv: "Ed25519"; x: string; kty: "OKP" };
        const privJwk = keyPair.privateKey.export({ format: "jwk" });

        const machineAttrs = {
          cpu_model: "Intel(R) Core(TM) i7-12700H",
          primary_mac: "00:11:22:33:44:55",
          system_uuid: "uuid-mcp-9e-node-01",
        };
        const machineId = deriveMachineId(machineAttrs);

        const advCfg = {
          schema: "cdas.adversary_config.v1",
          target: { start: ["node", "server.js"], port: 8080 },
          principals: { user1: { kind: "user" } },
          requests: [{ id: "ping", method: "GET", path: "/ping", principal: "user1", effect: "read" }],
          offline_licenses: {
            trusted_keys: [
              {
                kid: "ed25519_mcp_trusted",
                crv: "Ed25519",
                public_jwk: pubJwk,
                status: "ACTIVE",
                valid_from: 1700000000,
                valid_until: 1850000000,
              },
            ],
            revoked_license_ids: ["lic_blacklisted"],
            journal_path: "state/journal.json",
          },
        };
        writeFileSync(join(cdasDir, "adversary.json"), JSON.stringify(advCfg, null, 2));

        const header = {
          alg: "EdDSA" as const,
          crv: "Ed25519" as const,
          typ: "CDAS-OFFLINE-LICENSE" as const,
          kid: "ed25519_mcp_trusted",
          v: 1 as const,
        };
        const payload = {
          license_id: "lic_mcp_valid_001",
          schema_version: 1 as const,
          subject: "mcp-test-subject",
          issued_at: 1776250000,
          not_before: 1776250000,
          expires_at: 1807790000,
          machine_id: machineId,
          features: ["mcp_verification"],
          watermark_seq: 1,
        };

        const token = signOfflineLicense(header, payload, privJwk);
        writeFileSync(join(root, "license.token"), token, "utf8");

        const secret = "mcp_journal_secure_key_123";

        // 1. Path traversal rejection
        const travRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: { root, license_path: "../outside.token", current_time: 1776260000 },
        });
        expect(text(travRes)).toContain("PATH_TRAVERSAL_DISALLOWED");

        // 2. Missing current_time rejection (enforces determinism)
        const noTimeRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: { root, license_path: "license.token" },
        });
        expect(text(noTimeRes)).toContain("INVALID_ARGUMENT: current_time must be explicitly supplied");

        // 3. Valid machine-bound license verification with journal creation
        mkdirSync(join(root, "state"), { recursive: true });
        const validRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: "state/journal.json",
            journal_hmac_secret: secret,
          },
        });
        expect((validRes as { isError?: boolean }).isError).toBeFalsy();
        const validJson = JSON.parse(text(validRes)) as { status: string; reason_code: string; partial_rollback_protection?: boolean };
        expect(validJson.status).toBe("PASS");
        expect(validJson.reason_code).toBe("LICENSE_VERIFIED");
        expect(validJson.partial_rollback_protection).toBe(true); // first run without prior journal

        // 4. Persistence check: journal was created on disk
        const { existsSync } = await import("node:fs");
        expect(existsSync(join(root, "state", "journal.json"))).toBe(true);

        // 5. Rollback detection across invocations: second invocation with earlier time fails closed
        const rollbackRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776255000, // earlier than last_verified_at (1776260000)
            machine_attributes: machineAttrs,
            state_path: "state/journal.json",
            journal_hmac_secret: secret,
          },
        });
        const rollbackJson = JSON.parse(text(rollbackRes)) as { status: string; reason_code: string };
        expect(rollbackJson.status).toBe("FAIL");
        expect(rollbackJson.reason_code).toBe("CLOCK_ROLLBACK_DETECTED");

        // 6. Repeated verification of identical active license advances time and persists atomically
        const repeatRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776265000, // advanced time >= 1776260000
            machine_attributes: machineAttrs,
            state_path: "state/journal.json",
            journal_hmac_secret: secret,
          },
        });
        const repeatJson = JSON.parse(text(repeatRes)) as { status: string; reason_code: string };
        expect(repeatJson.status).toBe("PASS");
        expect(repeatJson.reason_code).toBe("LICENSE_VERIFIED");

        // 7. Distinct license presenting the same watermark sequence is rejected
        const distinctPayload = { ...payload, license_id: "lic_mcp_distinct_002" };
        const distinctToken = signOfflineLicense(header, distinctPayload, privJwk);
        writeFileSync(join(root, "license2.token"), distinctToken, "utf8");

        const collisionRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license2.token",
            current_time: 1776266000,
            machine_attributes: machineAttrs,
            state_path: "state/journal.json",
            journal_hmac_secret: secret,
          },
        });
        const collisionJson = JSON.parse(text(collisionRes)) as { status: string; reason_code: string };
        expect(collisionJson.status).toBe("FAIL");
        expect(collisionJson.reason_code).toBe("STALE_LICENSE_SEQUENCE");

        // 8. Corrupted journal state detection
        writeFileSync(join(root, "state", "journal.json"), JSON.stringify({ schema: "cdas.rollback_journal.v1", journal_hmac: "tampered" }));
        const corruptRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776270000,
            machine_attributes: machineAttrs,
            state_path: "state/journal.json",
            journal_hmac_secret: secret,
          },
        });
        const corruptJson = JSON.parse(text(corruptRes)) as { status: string; reason_code: string };
        expect(corruptJson.status).toBe("FAIL");
        expect(corruptJson.reason_code).toBe("ROLLBACK_STATE_CORRUPT");

        // 9. Key validity boundary enforcement: evaluation after key valid_until fails closed
        const keyExpRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            token,
            current_time: 1860000000, // key expired at 1850000000
            machine_attributes: machineAttrs,
          },
        });
        const keyExpJson = JSON.parse(text(keyExpRes)) as { status: string; reason_code: string };
        expect(keyExpJson.status).toBe("FAIL");
        expect(keyExpJson.reason_code).toBe("KEY_EXPIRED");

        // 10. Symlink traversal rejection (if OS allows symlink creation)
        const { symlinkSync } = await import("node:fs");
        try {
          symlinkSync(join(root, "license.token"), join(root, "license-link.token"), "file");
          const symlinkRes = await c.callTool({
            name: "cdas_test_offline_license",
            arguments: {
              root,
              license_path: "license-link.token",
              current_time: 1776267000,
              machine_attributes: machineAttrs,
            },
          });
          expect(text(symlinkRes)).toContain("PATH_TRAVERSAL_DISALLOWED");
        } catch {
          // symlink creation not permitted in current OS privileges
        }

        // 11. Concurrency lock contention timeout fails closed
        const contendedLockPath = join(root, "state", "contended.json.lock");
        writeFileSync(contendedLockPath, JSON.stringify({ pid: process.pid, acquired_at: "2026-01-01T00:00:00.000Z" }), "utf8");
        try {
          const contendRes = await c.callTool({
            name: "cdas_test_offline_license",
            arguments: {
              root,
              license_path: "license.token",
              current_time: 1776260000,
              machine_attributes: machineAttrs,
              state_path: "state/contended.json",
              journal_hmac_secret: secret,
            },
          });
          expect(text(contendRes)).toContain("CONCURRENT_JOURNAL_UPDATE_IN_PROGRESS");
        } finally {
          const { rmSync } = await import("node:fs");
          try { rmSync(contendedLockPath, { force: true }); } catch { /* ignore */ }
        }

        // 12. Concurrent invocations serialized cleanly without race conditions
        const p1 = c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: "state/concurrent.json",
            journal_hmac_secret: secret,
          },
        });
        const p2 = c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260500,
            machine_attributes: machineAttrs,
            state_path: "state/concurrent.json",
            journal_hmac_secret: secret,
          },
        });
        const [res1, res2] = await Promise.all([p1, p2]);
        const json1 = JSON.parse(text(res1)) as { status: string; reason_code: string };
        const json2 = JSON.parse(text(res2)) as { status: string; reason_code: string };
        expect(json1.status).toBe("PASS");
        expect(json2.status).toBe("PASS");
        expect(existsSync(join(root, "state", "concurrent.json"))).toBe(true);
        expect(existsSync(join(root, "state", "concurrent.json.lock"))).toBe(false);

        // 13. Out-of-order completion and monotonic watermark regression resistance
        const oooStatePath = "state/ooo_journal.json";
        const payloadSeq10 = { ...payload, license_id: "lic_seq_10", watermark_seq: 10 };
        const tokenSeq10 = signOfflineLicense(header, payloadSeq10, privJwk);
        const payloadSeq5 = { ...payload, license_id: "lic_seq_5", watermark_seq: 5 };
        const tokenSeq5 = signOfflineLicense(header, payloadSeq5, privJwk);

        // First commit higher sequence 10
        const resSeq10 = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            token: tokenSeq10,
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: oooStatePath,
            journal_hmac_secret: secret,
          },
        });
        const jsonSeq10 = JSON.parse(text(resSeq10)) as { status: string; reason_code: string };
        expect(jsonSeq10.status).toBe("PASS");

        // Out-of-order lower sequence 5 arrives and attempts persistence
        const resSeq5 = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            token: tokenSeq5,
            current_time: 1776261000,
            machine_attributes: machineAttrs,
            state_path: oooStatePath,
            journal_hmac_secret: secret,
          },
        });
        const jsonSeq5 = JSON.parse(text(resSeq5)) as { status: string; reason_code: string };
        expect(jsonSeq5.status).toBe("FAIL");
        expect(jsonSeq5.reason_code).toBe("STALE_LICENSE_SEQUENCE");

        // The final persisted watermark must never decrease: remains 10
        const oooRaw = readFileSync(join(root, oooStatePath), "utf8");
        const oooJournal = JSON.parse(oooRaw) as { high_watermark_seq: number; last_license_id: string };
        expect(oooJournal.high_watermark_seq).toBe(10);
        expect(oooJournal.last_license_id).toBe("lic_seq_10");

        // 14. Defensible Concurrency & Integrity Hardening Regression Suite

        // Part A: Stale lock with dead PID is NOT automatically reclaimed; fails closed and preserves lock file for operator inspection
        const staleLockPath = join(root, "state", "stale_safe.json.lock");
        const stalePayload = JSON.stringify({ pid: 99999999, acquired_at: "2026-01-01T00:00:00.000Z", token: "stale_token_dead_pid" });
        writeFileSync(staleLockPath, stalePayload, "utf8");
        const staleRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: "state/stale_safe.json",
            journal_hmac_secret: secret,
          },
        });
        expect(text(staleRes)).toContain("CONCURRENT_JOURNAL_UPDATE_IN_PROGRESS: timed out waiting for lock");
        // Verify the stale lock was NOT deleted and its contents are preserved intact
        expect(existsSync(staleLockPath)).toBe(true);
        expect(readFileSync(staleLockPath, "utf8")).toBe(stalePayload);
        const { rmSync: rmLock } = await import("node:fs");
        try { rmLock(staleLockPath, { force: true }); } catch { /* ignore */ }

        // Part B: Malformed lock file is not deleted; fails closed and preserves the file
        const malformedLockPath = join(root, "state", "malformed.json.lock");
        const malformedContent = "{ invalid: json... corrupted content !!";
        writeFileSync(malformedLockPath, malformedContent, "utf8");
        const malformedRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: "state/malformed.json",
            journal_hmac_secret: secret,
          },
        });
        expect(text(malformedRes)).toContain("CONCURRENT_JOURNAL_UPDATE_IN_PROGRESS: timed out waiting for lock");
        expect(existsSync(malformedLockPath)).toBe(true);
        expect(readFileSync(malformedLockPath, "utf8")).toBe(malformedContent);
        try { rmLock(malformedLockPath, { force: true }); } catch { /* ignore */ }

        // Part C: Empty/incomplete lock file is not deleted; fails closed and preserves the file
        const emptyLockPath = join(root, "state", "empty.json.lock");
        writeFileSync(emptyLockPath, "", "utf8");
        const emptyRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: "state/empty.json",
            journal_hmac_secret: secret,
          },
        });
        expect(text(emptyRes)).toContain("CONCURRENT_JOURNAL_UPDATE_IN_PROGRESS: timed out waiting for lock");
        expect(existsSync(emptyLockPath)).toBe(true);
        expect(readFileSync(emptyLockPath, "utf8")).toBe("");
        try { rmLock(emptyLockPath, { force: true }); } catch { /* ignore */ }

        // Part D: Failed lock initialization cleans up partial lock deterministically and does not leave an untracked lock
        const initFailLockPath = join(root, "state", "init_fail.json.lock");
        writeFileSync(`${initFailLockPath}.init_fail_trigger`, "1", "utf8");
        const initFailRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: "state/init_fail.json",
            journal_hmac_secret: secret,
          },
        });
        expect(text(initFailRes)).toContain("FAILED_TO_INITIALIZE_LOCK: SIMULATED_LOCK_INIT_FAILURE");
        // Verify that the partial lock file was cleanly unlinked and does NOT exist
        expect(existsSync(initFailLockPath)).toBe(false);

        // Part E: Cooperative lock release verifies ownership (token match) and refuses to delete a lock not bearing its token.
        // Under the cooperative-process threat model, cooperating processes do not replace active locks.
        // This test exercises detection of foreign lock content prior to unlinking, but does not claim atomicity against
        // non-cooperative / hostile filesystem mutation occurring between closeSync and unlinkSync.
        const releaseLockPath = join(root, "state", "release_safe.json.lock");
        writeFileSync(`${releaseLockPath}.release_replace_trigger`, "1", "utf8");
        const releaseRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            license_path: "license.token",
            current_time: 1776260000,
            machine_attributes: machineAttrs,
            state_path: "state/release_safe.json",
            journal_hmac_secret: secret,
          },
        });
        const releaseJson = JSON.parse(text(releaseRes)) as { status: string };
        expect(releaseJson.status).toBe("PASS");
        // Verify that the foreign replacement lock file was NOT deleted and its content was preserved intact
        expect(existsSync(releaseLockPath)).toBe(true);
        const retainedReleaseContent = JSON.parse(readFileSync(releaseLockPath, "utf8")) as { owner?: string; token?: string };
        expect(retainedReleaseContent.owner).toBe("trigger_release_replacement");
        expect(retainedReleaseContent.token).toBe("foreign_token_999");
        try { rmLock(releaseLockPath, { force: true }); } catch { /* ignore */ }

        // Part F: Failed journal write/rename preserves the last valid journal and never decreases its watermark
        const persistFailStateRel = "state/persist_fail.json";
        const persistFailStateAbs = join(root, persistFailStateRel);
        const initData = {
          schema: "cdas.rollback_journal.v1" as const,
          node_id: machineId,
          high_watermark_seq: 10,
          last_verified_at: 1776260000,
          last_license_id: "lic_init_10",
        };
        const { computeJournalHmac } = await import("@cdas/adversary");
        const initHmac = computeJournalHmac(initData, secret);
        writeFileSync(persistFailStateAbs, JSON.stringify({ ...initData, journal_hmac: initHmac }), "utf8");

        // Set trigger to simulate failure during journal write/rename
        writeFileSync(`${persistFailStateAbs}.persist_fail_trigger`, "1", "utf8");
        const higherSeqPayload = { ...payload, license_id: "lic_seq_15", watermark_seq: 15 };
        const higherSeqToken = signOfflineLicense(header, higherSeqPayload, privJwk);

        const persistFailRes = await c.callTool({
          name: "cdas_test_offline_license",
          arguments: {
            root,
            token: higherSeqToken,
            current_time: 1776261000,
            machine_attributes: machineAttrs,
            state_path: persistFailStateRel,
            journal_hmac_secret: secret,
          },
        });
        expect(text(persistFailRes)).toContain("FAILED_TO_PERSIST_JOURNAL: SIMULATED_JOURNAL_PERSIST_FAILURE");

        // Verify the original journal file remains completely intact and watermark has not regressed or corrupted
        const retainedJournal = JSON.parse(readFileSync(persistFailStateAbs, "utf8")) as { high_watermark_seq: number; last_license_id: string };
        expect(retainedJournal.high_watermark_seq).toBe(10);
        expect(retainedJournal.last_license_id).toBe("lic_init_10");
        // Verify lock file was released in finally even when journal persist threw
        expect(existsSync(`${persistFailStateAbs}.lock`)).toBe(false);
      });
    }, 60000);
  });
});
