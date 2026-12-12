import { describe, expect, it } from "vitest";
import { cpSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { randomUUID } from "node:crypto";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, contextFor, dedePolicyIdentity, documentFor, loadDede, withDedeReview } from "../src/dede.js";
import { withStage0 } from "../src/stage0.js";
import { environmentExecutionTool } from "../src/environment-execution.js";
import { createDedeExecution } from "../src/dede-execution.js";
import { createWorkspace, DEFAULT_SANDBOX, discoverDocker, discoverEnvironment, dockerExec, mintWindowsLocalReviewPermit, planWindowsEnvironmentRecipe, probeWindowsContainment, resolveEnvironment, runInWindowsSandbox } from "@cdas/runner";
import { runInventory } from "@cdas/repo-intel";
import { dedeScope } from "../src/dede.js";
import { cdasPolicy } from "../src/inventory.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";
import { NO_CONFIG } from "../src/config.js";

const enabled = process.env.CDAS_WINDOWS_DEDE_INTEGRATION === "1";
const fixture = (name: string) => readFileSync(new URL(`./fixtures/windows-dede/${name}`, import.meta.url), "utf8");

describe.skipIf(!enabled)("production Windows DEDE container acceptance", () => {
  it("serves cdas_build and cdas_test through the normal MCP server using Windows exported commands", async () => {
    const files = { "Acceptance.csproj": fixture("Acceptance.csproj"), "packages.lock.json": fixture("packages.lock.json"),
      "global.json": '{"sdk":{"version":"8.0.426","rollForward":"disable"}}',
      "Acceptance.cs": 'using Newtonsoft.Json; using Xunit; public class Acceptance { [Fact] public void LockedDependencyWorks() { Assert.Equal("42", JsonConvert.SerializeObject(42)); } }' };
    const root = fixtureRepo(files), cache = process.env.CDAS_CACHE_ROOT!;
    const scratchDir = testTempPath(import.meta.url, "mcp-scratch"); mkdirSync(scratchDir, { recursive: true });
    const server = createServer({ ...NO_CONFIG, memory_dir: testTempPath(import.meta.url, "memory"), cache_dir: cache, scratch_dir: scratchDir,
      setup: { downloads: "registry_only", dependency_source: "download_pinned", logging: "on", toolchain_updates: "off" } });
    const [a, b] = InMemoryTransport.createLinkedPair(); await server.connect(a);
    const client = new Client({ name: "windows-dede-acceptance", version: "1" }); await client.connect(b);
    try {
      for (const name of ["cdas_build", "cdas_test"]) {
        const response = await client.callTool({ name, arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: 1_200_000 });
        const result = JSON.parse((response.content as Array<{ text: string }>)[0]!.text);
        if (process.env.CDAS_WINDOWS_EVIDENCE_ROOT) {
          const destination = join(process.env.CDAS_WINDOWS_EVIDENCE_ROOT, name); mkdirSync(destination, { recursive: true });
          writeFileSync(join(destination, "response.json"), JSON.stringify(result, null, 2));
        }
        expect(result.status, JSON.stringify(result)).toBe("EXECUTED");
        expect(result.toolchains.some((record: { executed_version: string }) => record.executed_version === "8.0.426")).toBe(true);
        const bundle = JSON.parse(readFileSync(result.environment_specification.final, "utf8"));
        const actions = bundle.document.reconciliation.observations.filter((o: { kind: string }) => o.kind !== "property");
        expect(actions.every((o: { executor: string; outcome: string }) => o.executor === "CDAS.runInWindowsSandbox" && o.outcome === "succeeded")).toBe(true);
        if (name === "cdas_test") expect(actions.some((o: { hostResults: { status: string; value?: { verdict: string; passed: number } } }) => o.hostResults.status === "available" && o.hostResults.value?.verdict === "passing-tests" && o.hostResults.value.passed === 1)).toBe(true);
        if (process.env.CDAS_WINDOWS_EVIDENCE_ROOT) {
          const destination = join(process.env.CDAS_WINDOWS_EVIDENCE_ROOT, name); mkdirSync(destination, { recursive: true });
          cpSync(dirname(result.environment_specification.final), join(destination, "bundle"), { recursive: true });
          writeFileSync(join(destination, "response.json"), JSON.stringify(result, null, 2));
        }
      }
      for (const [path, content] of Object.entries(files)) expect(readFileSync(join(root, path), "utf8")).toBe(content);
    } finally { await client.close(); await server.close(); }
  }, 1_200_000);
  it("retains real build failure, timeout and cancellation and rejects stale source before dispatch", async () => {
    const files = {
      "Acceptance.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0-windows</TargetFramework></PropertyGroup><Target Name="Work"><Error Condition="Exists(\'fail.marker\')" Text="EXPECTED_WINDOWS_BUILD_FAILURE"/><Exec Condition="Exists(\'wait.marker\')" Command="ping -n 120 127.0.0.1 &gt;NUL"/><Message Text="WINDOWS_ACTION_OK" Importance="high"/></Target></Project>',
      "global.json": '{"sdk":{"version":"8.0.426","rollForward":"disable"}}',
    };
    const root = fixtureRepo(files), intake = await captureReviewStage0(root);
    const read = (path: string) => files[path as keyof typeof files] ?? null;
    const planned = planWindowsEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read), { containmentProbe: await probeWindowsContainment() });
    expect(planned.status, JSON.stringify(planned)).toBe("READY_FOR_FETCH");
    const image = `cdas-env:${planned.recipe_hash}`;
    const inspected = await dockerExec(discoverDocker(), ["image", "inspect", image, "--format", "{{.Id}}"]);
    expect(inspected.ok, inspected.stderr).toBe(true);
    const permit = mintWindowsLocalReviewPermit(image, planned.recipe_hash!, inspected.stdout.trim(), planned.recipe!.baseImage.reference);
    const storage = process.env.CDAS_WINDOWS_EVIDENCE_ROOT ?? testTempPath(import.meta.url, "windows-live");
    const review = { reviewId: `windows-errors-${randomUUID()}`, profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage };
    const binding = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() }).binding;
    const parent = testTempPath(import.meta.url, "windows-error-workspace"); mkdirSync(parent, { recursive: true });
    const workspace = createWorkspace({ root, files: binding.files, parent, name: "actions", limits: binding.limits });
    await withDedeReview(review, async () => {
      const sandbox = { config: { ...DEFAULT_SANDBOX, image }, environmentPermit: permit, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256, env: { DOTNET_NOLOGO: "1", DOTNET_CLI_TELEMETRY_OPTOUT: "1" }, timeoutMs: 120_000, maxOutputBytes: 64 * 1024 };
      const execution = await createDedeExecution({ root, profile: intake.dede!, deny: [], storage, action: "build", overlays: {}, selections: {}, exclusions: [], provisioning: planned.recipe!, sandbox,
        commands: [{ executable: "dotnet", args: ["msbuild", "Acceptance.csproj", "-target:Work", "-nologo"], text: "dotnet msbuild Acceptance.csproj -target:Work -nologo", scope: { units: ["dotnet:Acceptance.csproj"], manifests: ["Acceptance.csproj"], cwd: ".", purpose: "build", group: "review-worker", tools: ["dotnet"] } }],
        adapter: { os: "windows", run: (spec, cwd) => runInWindowsSandbox({ ...spec, environmentPermit: permit, cwd }) } });
      try {
        writeFileSync(join(workspace.dir, "fail.marker"), "controlled failure");
        const failed = await execution.execute(0, sandbox);
        expect(failed.outcome).toBe("EXITED"); expect(failed.exit_code).not.toBe(0);
        expect(failed.stdout).toContain("EXPECTED_WINDOWS_BUILD_FAILURE");
        unlinkSync(join(workspace.dir, "fail.marker"));
        writeFileSync(join(workspace.dir, "wait.marker"), "controlled wait");
        const timed = await execution.execute(0, { ...sandbox, timeoutMs: 5000 });
        expect(timed.outcome).toBe("TIMEOUT"); expect(timed.evidence.cleanup_verified).toBe(true);
        const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 30_000);
        try { const cancelled = await execution.execute(0, { ...sandbox, signal: controller.signal }); expect(cancelled.evidence.cleanup_verified).toBe(true); }
        finally { clearTimeout(timer); }
        // Break only the disposable project copy, forcing a real offline restore
        // process failure while the bound source and runtime remain unchanged.
        writeFileSync(join(workspace.dir, "Acceptance.csproj"), "<Project><broken>");
        const install = await createDedeExecution({ root, profile: intake.dede!, deny: [], storage, action: "build", overlays: {}, selections: {}, exclusions: [], provisioning: planned.recipe!, sandbox,
          commands: [{ executable: "dotnet", args: ["restore", "Acceptance.csproj", "--source", "C:\\work\\missing-feed", "--locked-mode"], text: "dotnet restore Acceptance.csproj --source C:\\work\\missing-feed --locked-mode", scope: { units: ["dotnet:Acceptance.csproj"], manifests: ["Acceptance.csproj"], cwd: ".", purpose: "install", group: "review-worker", tools: ["dotnet"] } }],
          adapter: { os: "windows", run: (spec, cwd) => runInWindowsSandbox({ ...spec, environmentPermit: permit, cwd }) } });
        const failedInstall = await install.execute(0, sandbox);
        expect(failedInstall.outcome).toBe("EXITED"); expect(failedInstall.exit_code).not.toBe(0);
        const installFinal = await install.finish();
        const installedBundle = await loadDede(installFinal.path, contextFor(documentFor(intake.dede!)), installFinal.access);
        expect(installedBundle.bundle.document.reconciliation.observations.at(-1)).toMatchObject({ kind: "installation", outcome: "failed" });
        writeFileSync(join(root, "Acceptance.csproj"), `${files["Acceptance.csproj"]}\n<!-- source changed -->`);
        await expect(execution.execute(0, sandbox)).rejects.toMatchObject({ code: "BINDING_MISMATCH" });
        const final = await execution.finish();
        const { bundle } = await loadDede(final.path, contextFor(documentFor(intake.dede!)), final.access);
        expect(bundle.document.reconciliation.observations.filter(o => o.kind === "execution").map(o => o.outcome)).toEqual(["failed", "timed-out", "cancelled"]);
        writeFileSync(join(storage, "failure-acceptance.json"), JSON.stringify({ passed: true, exports: { initial: execution.initialExport.path, final: final.path }, installationFailureExport: installFinal.path, outcomes: ["failed", "timed-out", "cancelled"], staleBindingRejected: true }, null, 2));
      } finally { workspace.destroy(); }
    });
  }, 1_200_000);
  it("loads its own exported restore/build/test graph and retains measured controls, runtime and application results", async () => {
    const root = fixtureRepo({
      "Acceptance.csproj": fixture("Acceptance.csproj"),
      "packages.lock.json": fixture("packages.lock.json"),
      "global.json": JSON.stringify({ sdk: { version: "8.0.426", rollForward: "disable" } }),
      "Acceptance.cs": 'using Newtonsoft.Json; using Xunit; public class Acceptance { [Fact] public void LockedDependencyWorks() { Assert.Equal("42", JsonConvert.SerializeObject(42)); } }',
    });
    const intake = await captureReviewStage0(root);
    const storage = process.env.CDAS_WINDOWS_EVIDENCE_ROOT ?? testTempPath(import.meta.url, "windows-live");
    mkdirSync(storage, { recursive: true });
    const review = { reviewId: `windows-live-${randomUUID()}`, profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage };
    await withStage0(intake, () => withDedeReview(review, async () => {
      const scratchDir = testTempPath(import.meta.url, "production-scratch"); mkdirSync(scratchDir, { recursive: true });
      const response = await environmentExecutionTool("test", { root, authorize: true, approveDownload: true, downloads: "registry_only", scratchDir });
      const result = JSON.parse(response.text);
      writeFileSync(join(storage, "production-result.json"), JSON.stringify(result, null, 2));
      expect(result.status, JSON.stringify(result)).toBe("EXECUTED");
      expect(response.ok).toBe(true);
      expect(result.environment_specification).toBeTruthy();
      const loaded = await loadDede(result.environment_specification.final, contextFor(documentFor(intake.dede!)), { reviewId: review.reviewId, storage });
      const document = loaded.bundle.document;
      const observations = document.reconciliation.observations;
      const commands = document.plan.recipes.flatMap(r => r.commands);
      expect(commands.some(c => c.purpose === "install" && c.kind === "exec" && c.argv.includes("--locked-mode"))).toBe(true);
      expect(commands.some(c => c.purpose === "build")).toBe(true);
      expect(commands.some(c => c.purpose === "test")).toBe(true);
      expect(observations.some(o => o.properties["runtime.version"]?.status === "available")).toBe(true);
      const actions = observations.filter(o => o.kind !== "property");
      expect(actions).toHaveLength(commands.length);
      expect(actions.every(o => o.executor === "CDAS.runInWindowsSandbox" && o.outcome === "succeeded")).toBe(true);
      expect(actions.every(o => o.controls.status === "available")).toBe(true);
      for (const action of actions) {
        expect(action.controls).toMatchObject({ status: "available", value: { platform: "windows", user: "ContainerUser", isolation: "hyperv", network: "none" } });
        expect(action.artifacts.length).toBeGreaterThan(0);
        for (const artifact of action.artifacts) expect(readFileSync(join(dirname(result.environment_specification.final), artifact.path)).length).toBeGreaterThan(0);
      }
      expect(actions.find(o => o.kind === "execution" && o.command.status === "available" && o.command.value.purpose === "test")?.hostResults)
        .toMatchObject({ status: "available", value: { authority: "CDAS", verdict: "passing-tests", passed: 1, complete: true, parser: { status: "available", value: { id: "vstest-console" } } } });
      expect(result.dependency_notes.join(" ")).toContain("offline feed");
      expect(document.profile.sourceDigest).toBe(intake.dede!.sourceDigest);
      writeFileSync(join(storage, "production-acceptance.json"), JSON.stringify({ passed: true, reviewId: review.reviewId, sourceDigest: document.profile.sourceDigest, exports: result.environment_specification, commands: commands.length, observations: observations.length, image: result.image_digest }, null, 2));
    }));
  }, 1_200_000);
});
