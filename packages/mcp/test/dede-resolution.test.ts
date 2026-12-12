import { describe, expect, it } from "vitest";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { createReader, runInventory } from "@cdas/repo-intel";
import { bindingHash } from "@cdas/store";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, dedePolicyIdentity, dedeScope, documentFor, hostPlanningInputs, withDedeReview } from "../src/dede.js";
import { resolveReviewEnvironment, reviewPlanningInputs, compileReviewCommands, bindHostCommands } from "../src/environment-resolution.js";
import { environmentPlanTool } from "../src/environment.js";
import { cdasPolicy } from "../src/inventory.js";
import { stage0DiscoverySummary, withStage0 } from "../src/stage0.js";
import { buildReport } from "../src/report-builder.js";

describe("shared review planning and execution inputs", () => {
  it("preserves native declarations and targets without treating compiler executables as versions", async () => {
    const root = fixtureRepo({ 'CMakeLists.txt': 'cmake_minimum_required(VERSION 3.20)\nproject(example LANGUAGES CXX)\nset(CMAKE_CXX_COMPILER g++)\nset(CMAKE_SYSTEM_NAME Windows)\n', 'main.cpp': 'int main(){return 0;}', 'app/app.csproj': '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0-windows</TargetFramework></PropertyGroup></Project>' });
    const profile = (await captureReviewStage0(root)).dede!;
    const cpp = profile.projects.find(p => p.details?.ecosystem === 'cpp')!;
    expect(cpp.runtime).toEqual([]);
    expect(profile.declarations).toContainEqual(expect.objectContaining({ kind: 'cmake.cxx_compiler', value: 'g++', subject: cpp.id }));
    expect(cpp.details!.target.os).toEqual(['win32']);
    expect(profile.projects.find(p => p.details?.ecosystem === 'dotnet')!.details!.target.os).toEqual(['win32']);
    expect(profile.requirements).toContainEqual(expect.objectContaining({ id: `cdas:${cpp.id}:dependencies`, disposition: 'unsupported' }));
    const inputs = hostPlanningInputs();
    const linux = { ...inputs, context: { ...inputs.context!, platform: { status: 'available' as const, value: { os: 'linux', architecture: 'x64' } } } };
    expect(documentFor(profile, linux).plan.recipes.find(r => r.project === cpp.id)!.unresolved).toContain('Target platform incompatible with execution context');
    writeFileSync(join(root, 'CMakeLists.txt'), 'cmake_minimum_required(VERSION 3.20)\nproject(example LANGUAGES CXX)\nset(CMAKE_CXX_COMPILER clang++)\n');
    const clang = (await captureReviewStage0(root)).dede!;
    expect(documentFor(clang).plan.recipes.find(r => r.project === cpp.id)!.runtime).toMatchObject({ tool: 'clang', status: 'selected', selected: '19.1.7' });
    writeFileSync(join(root, 'CMakeLists.txt'), 'project(example LANGUAGES CXX)\nset(CMAKE_CXX_COMPILER custom-cxx)\n');
    const unknown = (await captureReviewStage0(root)).dede!;
    expect(unknown.requirements).toContainEqual(expect.objectContaining({ disposition: 'unsupported', predicate: 'Declared compiler requires resolution against host compiler provisioning' }));
    expect(documentFor(unknown).plan.recipes.find(r => r.project === cpp.id)!.unresolved).toContain('Declared package manager, tool or platform configuration requires resolution');
  });
  it("retains loose Node source alongside a separate npm project", async () => {
    const intake = await captureReviewStage0(fixtureRepo({ 'app/package.json': '{"name":"app"}', 'app/index.js': 'module.exports=1;', 'loose.js': 'module.exports=2;' }));
    const profile = intake.dede!;
    expect(profile.projects.some(p => p.id === 'app')).toBe(true);
    expect(stage0DiscoverySummary(intake)).toMatchObject({ unassociated_source_files: [] });
    expect(profile.projects.some(p => p.manifest.path === 'loose.js')).toBe(false);
  });
  it("reuses matching nested resolution, matches preview, and invalidates changed overlays/selections/source", async () => {
    const root = fixtureRepo({ "package.json": '{"name":"fixture","scripts":{"test":"node --test --test-reporter=tap test.cjs"}}', "test.cjs": "require('node:test').test('x',()=>{});" });
    const intake = await captureReviewStage0(root), profile = intake.dede!;
    const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
    const hash = bindingHash(binding), reader = createReader(root, binding);
    await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile, policyIdentity: dedePolicyIdentity() }, async () => {
      const a = resolveReviewEnvironment(reader, {}, {}, hash), b = resolveReviewEnvironment(reader, {}, {}, hash);
      expect(b).toBe(a);
      const preview = JSON.parse(environmentPlanTool({ root }).text);
      expect(preview.resolution).toEqual(a.resolution);
      const lock = '{"lockfileVersion":3,"packages":{"":{}}}', overlays = { "package-lock.json": lock };
      const changed = resolveReviewEnvironment(reader, overlays, {}, hash);
      expect(changed).not.toBe(a);
      const inputs = reviewPlanningInputs(hostPlanningInputs(), profile, { overlays, selections: {}, exclusions: [] });
      const commandInputs = bindHostCommands(profile, inputs, compileReviewCommands(changed.resolution, "test", changed.allPaths, changed.read).commands, "test");
      const document = documentFor(profile, commandInputs);
      expect(document.plan.recipes[0]!.lockOrigin).toBe("cached");
      expect(profile.projects[0]!.lock.status).toBe("absent");
      expect(profile.inventory.entries.some(e => e.path === "package-lock.json")).toBe(false);
      const selected = hostPlanningInputs({ "node-26.12.1": "22.1.0" });
      expect(selected.capabilities.tools).toContain("npm");
      expect(selected.capabilities.tools).toContain("cmake");
      expect(selected.catalog.tools.cmake).toEqual([{ version: "3.31.12", testedDefault: true }]);
      expect(selected.catalog.tools.npm!.length).toBeGreaterThan(0);
      expect(selected.userChoices.node).toBe("22.1.0");
      expect(documentFor(profile, selected).plan.recipes[0]!.runtime).toMatchObject({ selected: "22.1.0", origin: "user" });
      expect(resolveReviewEnvironment(reader, overlays, { "node-26.12.1": "22.1.0" }, hash)).not.toBe(changed);
      writeFileSync(join(root, "test.cjs"), "// changed\n");
      const fresh = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() }).binding;
      expect(() => resolveReviewEnvironment(createReader(root, fresh), {}, {}, bindingHash(fresh))).toThrow("authorized review");
      const recaptured = await captureReviewStage0(root);
      expect(recaptured.dede!.sourceDigest).not.toBe(profile.sourceDigest);
    }));
  });
  it("retains mixed source indicators and blocks policy-mismatched reuse", async () => {
    const root = fixtureRepo({ "app.js": "module.exports=1;", "calc.py": "def add(a,b): return a+b" });
    const intake = await captureReviewStage0(root), profile = intake.dede!;
    expect(profile.inventory.entries.map(entry => entry.path)).toEqual(expect.arrayContaining(["app.js", "calc.py"]));
    // Directory fallback describes dependency scope; loose Node scripts still
    // bind an inferred Node owner when no npm manifest covers them.
    expect(profile.projects.some(p => p.manifest.path === "app.js")).toBe(true);
    expect(profile.projects.some(p => p.details?.ecosystem === "python")).toBe(true);
    const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
    await withDedeReview({ reviewId: "foreign", profile, policyIdentity: "foreign", storage: testTempPath(import.meta.url, "exports") }, async () => {
      expect(() => resolveReviewEnvironment(createReader(root, binding), {}, {}, bindingHash(binding))).toThrow("authorized review");
    });
  });
  it("exports restore before a .NET build instead of executing an undocumented prerequisite", async () => {
    const root = fixtureRepo({ "app/app.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>', "app/Program.cs": 'System.Console.WriteLine("ok");' });
    const intake = await captureReviewStage0(root), binding = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() }).binding;
    await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: intake.dede!, policyIdentity: dedePolicyIdentity() }, () => {
      const shared = resolveReviewEnvironment(createReader(root, binding), {}, {}, bindingHash(binding));
      const commands = compileReviewCommands(shared.resolution, "build", shared.allPaths, shared.read).commands;
      const build = commands.findIndex(c => c.executable === "dotnet" && c.args[0] === "build");
      expect(build).toBeGreaterThan(0);
      expect(commands[build - 1]).toMatchObject({ executable: "dotnet", args: ["restore", "app/app.csproj"] });
      expect(intake.dede!.projects.find(p => p.manifest.path === "app/app.csproj")!.details!.lockOrigin).toBe("absent");
    }));
  });
  it("reports partial environment discovery and bundle paths alongside independent host execution outcomes", () => {
    const records = [
      { tool: "cdas_environment_plan", args: {}, isError: false, ms: 1, text: JSON.stringify({ resolution: { units: [] }, environment_specification: { profile: { coverage: { status: "PARTIAL", resolved: 2, required: 3 }, limitations: ["Unsupported service probe"] }, plan: { environmentId: "configuration-id" } } }) },
      { tool: "cdas_build", args: {}, isError: false, ms: 1, text: JSON.stringify({ status: "EXECUTED", commands: [{ command: "node build.js", outcome: "EXITED", exit_code: 0 }], environment_specification: { initial: "external/initial/environment.json", final: "external/final/environment.json" } }) },
    ];
    const report = buildReport("fixture", "fixture-root", records, "2026-11-19T00:00:00Z");
    expect(report).toContain("Environment discovery: PARTIAL (environment requirements only; 2/3 resolved)");
    expect(report).toContain("Unsupported service probe");
    expect(report).toContain("Observed environment bundle: external/final/environment.json");
    expect(report).toMatch(/cdas_build\s+\[COMPLETED\] EXECUTED/);
  });
});
