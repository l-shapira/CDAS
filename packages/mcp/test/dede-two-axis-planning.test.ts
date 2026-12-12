import { describe, expect, it } from "vitest";
import { createReader, runInventory } from "@cdas/repo-intel";
import { planEnvironmentRecipe } from "@cdas/runner";
import { bindingHash } from "@cdas/store";
import { captureReviewStage0, dedeScope, documentFor, hostPlanningInputs, resolveOverlayLockRequirements } from "../src/dede.js";
import { bindExecutionPlanning } from "../src/dede-execution-planning.js";
import { bindHostCommands, compileReviewCommands, resolveReviewEnvironment, reviewPlanningInputs } from "../src/environment-resolution.js";
import { buildResultFromTest } from "../src/build-from-test.js";
import { classifyResult } from "../src/report-builder.js";
import { cdasPolicy } from "../src/inventory.js";
import { fixtureRepo } from "../../store/test/helpers.js";
import { withReviewExport } from "./dede-test-context.js";

/**
 * Two-axis planning & classification verification (fast, no Docker required).
 * Ensures minimal / zero-dependency / multi-subproject shapes across all 5
 * supported ecosystems plan cleanly with zero blocked DEDE actions and zero
 * false INCOMPLETE report classifications.
 */
describe("Two-axis planning matrix (all 5 ecosystems)", () => {
  async function planAndVerify(files: Record<string, string>) {
    const root = fixtureRepo(files);
    const stage0 = await captureReviewStage0(root);
    const profile = stage0.dede!;
    const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
    const shared = await withReviewExport(root, () =>
      resolveReviewEnvironment(createReader(root, binding), {}, {}, bindingHash(binding)),
    );
    const compiled = await withReviewExport(root, () =>
      compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read),
    );
    const recipe = planEnvironmentRecipe(shared.resolution, shared.read).recipe!;
    const base = reviewPlanningInputs(hostPlanningInputs(), profile, { overlays: {}, selections: {}, exclusions: shared.exclusions });
    const ctx = { ...base.context!, platform: { status: "available" as const, value: { os: "linux", architecture: "x64" } } };
    const bound = bindHostCommands(profile, { ...base, context: ctx }, compiled.commands, "test");
    const executionInputs = bindExecutionPlanning(profile, bound, compiled.commands, recipe);
    const doc = documentFor(profile, executionInputs);
    return { stage0, profile, compiled, doc };
  }

  it("plans zero-dependency multi-subproject Node.js with top-level JS files and no lockfile", async () => {
    const { profile, compiled, doc } = await planAndVerify({
      "program1/package.json": JSON.stringify({ name: "sample1", version: "1.0.0", private: true, scripts: { start: "node Program1.js" } }),
      "program1/Program1.js": "console.log('hello 1');\n",
      "program2/package.json": JSON.stringify({ name: "sample2", version: "1.0.0", private: true, scripts: { start: "node Program2.js" } }),
      "program2/Program2.js": "console.log('hello 2');\n",
    });
    expect(profile.requirements.filter(r => r.id.startsWith("lock:")).every(r => r.disposition === "resolved")).toBe(true);
    expect(compiled.commands.some(c => c.scope?.purpose === "install")).toBe(true);
    expect(compiled.commands.some(c => c.scope?.purpose === "build")).toBe(true);
    expect(compiled.commands.some(c => c.scope?.purpose === "test")).toBe(true);
    expect(doc.plan.execution?.unresolved ?? [], JSON.stringify(doc.plan.execution?.unresolved)).toEqual([]);
    expect(doc.plan.execution?.actions.every(a => a.status === "planned")).toBe(true);
  });

  it("plans zero-dependency multi-subproject Python with pyproject.toml and no lockfile", async () => {
    const { profile, compiled, doc } = await planAndVerify({
      "program1/pyproject.toml": "[project]\nname = 'sample1'\nversion = '0.1.0'\nrequires-python = '>=3.10'\n",
      "program1/Program1.py": "print('hello 1')\n",
      "program2/pyproject.toml": "[project]\nname = 'sample2'\nversion = '0.1.0'\nrequires-python = '>=3.10'\n",
      "program2/Program2.py": "print('hello 2')\n",
    });
    expect(profile.requirements.filter(r => r.id.endsWith(":dependencies")).every(r => r.disposition === "resolved")).toBe(true);
    expect(compiled.commands.some(c => c.scope?.purpose === "install")).toBe(true);
    expect(compiled.commands.some(c => c.scope?.purpose === "build")).toBe(true);
    expect(compiled.commands.some(c => c.scope?.purpose === "test")).toBe(true);
    expect(doc.plan.execution?.unresolved ?? [], JSON.stringify(doc.plan.execution?.unresolved)).toEqual([]);
    expect(doc.plan.execution?.actions.every(a => a.status === "planned")).toBe(true);
  });

  it("plans zero-NuGet multi-subproject C# console apps", async () => {
    const csproj = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>\n';
    const { compiled, doc } = await planAndVerify({
      "program1/Sample.csproj": csproj,
      "program1/Program1.cs": 'Console.WriteLine("hello 1");\n',
      "program2/Sample.csproj": csproj,
      "program2/Program2.cs": 'Console.WriteLine("hello 2");\n',
    });
    expect(compiled.commands.filter(c => c.executable === "dotnet" && c.args[0] === "restore").length).toBe(2);
    expect(compiled.commands.filter(c => c.executable === "dotnet" && c.args[0] === "build").length).toBe(2);
    expect(doc.plan.execution?.unresolved ?? [], JSON.stringify(doc.plan.execution?.unresolved)).toEqual([]);
    expect(doc.plan.execution?.actions.every(a => a.status === "planned")).toBe(true);
  });

  it("plans multi-subproject ASP.NET Web APIs and discovers endpoints", async () => {
    const csproj = '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup></Project>\n';
    const { stage0, compiled, doc } = await planAndVerify({
      "program1/Sample.csproj": csproj,
      "program1/Program1.cs": 'var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/hello", () => "ok");\napp.Run();\n',
      "program2/Sample.csproj": csproj,
      "program2/Program2.cs": 'var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/health", () => "ok");\napp.Run();\n',
    });
    expect(stage0.application_profile?.web_based).toBe(true);
    expect(stage0.application_profile?.production_endpoints).toBe(2);
    expect(compiled.commands.filter(c => c.executable === "dotnet" && c.args[0] === "build").length).toBe(2);
    expect(doc.plan.execution?.unresolved ?? [], JSON.stringify(doc.plan.execution?.unresolved)).toEqual([]);
    expect(doc.plan.execution?.actions.every(a => a.status === "planned")).toBe(true);
  });

  it("plans minimal multi-subproject C++ CMake apps without CTest", async () => {
    const { compiled, doc } = await planAndVerify({
      "program1/CMakeLists.txt": "cmake_minimum_required(VERSION 3.15)\nproject(sample1 LANGUAGES CXX)\nadd_executable(sample1 Program1.cpp)\nset_property(TARGET sample1 PROPERTY CXX_STANDARD 17)\n",
      "program1/Program1.cpp": "#include <iostream>\nint main(){std::cout<<1<<'\\n';return 0;}\n",
      "program2/CMakeLists.txt": "cmake_minimum_required(VERSION 3.15)\nproject(sample2 LANGUAGES CXX)\nadd_executable(sample2 Program2.cpp)\nset_property(TARGET sample2 PROPERTY CXX_STANDARD 17)\n",
      "program2/Program2.cpp": "#include <iostream>\nint main(){std::cout<<2<<'\\n';return 0;}\n",
    });
    expect(compiled.commands.filter(c => c.executable === "cmake" && c.args[0] === "-S").length).toBe(2);
    expect(compiled.commands.filter(c => c.executable === "cmake" && c.args[0] === "--build").length).toBe(2);
    expect(doc.plan.execution?.unresolved ?? [], JSON.stringify(doc.plan.execution?.unresolved)).toEqual([]);
    expect(doc.plan.execution?.actions.every(a => a.status === "planned")).toBe(true);
  });

  it("classifies stage0 intake v3 and NOT_APPLICABLE build-from-test without false INCOMPLETE", () => {
    const stage0v3 = {
      schema: "cdas.stage0_intake.v3",
      source_binding_digest: "abc123",
      dede: { projects: [] },
      inventory: { projects: [{ format: "pyproject-toml", status: "NOT_PERFORMED" }] },
    };
    expect(classifyResult("cdas_stage0_preflight", stage0v3, false)).toEqual({ status: "COMPLETED" });

    const buildFromNa = JSON.parse(buildResultFromTest(JSON.stringify({
      status: "NOT_APPLICABLE",
      commands: [],
      reasons: ["no test command was discovered"],
    })));
    expect(buildFromNa.status).toBe("NOT_APPLICABLE");
    expect(classifyResult("cdas_build", buildFromNa, false)).toEqual({ status: "COMPLETED" });
  });

  it("resolves Python dependency requirements when pylock.toml overlay is supplied", async () => {
    const pylock = [
      'lock-version = "1.0"',
      'created-by = "cdas"',
      "",
      "[[packages]]",
      'name = "pytest"',
      'version = "8.3.4"',
      `wheels = [{ name = "pytest-8.3.4-py3-none-any.whl", url = "https://files.pythonhosted.org/packages/py/pytest-8.3.4-py3-none-any.whl", hashes = { sha256 = "${"a".repeat(64)}" } }]`,
      "",
    ].join("\n");
    const root = fixtureRepo({
      "pyproject.toml": '[project]\nname = "ats"\nversion = "0.1.0"\nrequires-python = ">=3.11"\ndependencies = []\n',
      "requirements.txt": "pytest>=8.0.0\n",
      "tests/test_ok.py": "def test_ok():\n    assert True\n",
    });
    const stage0 = await captureReviewStage0(root);
    const overlays = { "pylock.toml": pylock };
    const profile = resolveOverlayLockRequirements(stage0.dede!, overlays);
    expect(profile.requirements.find(r => r.id === "cdas:python:pyproject.toml:dependencies")?.disposition).toBe("resolved");
    const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
    const shared = await withReviewExport(root, () =>
      resolveReviewEnvironment(createReader(root, binding), overlays, {}, bindingHash(binding)),
    );
    const compiled = await withReviewExport(root, () =>
      compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read),
    );
    const recipe = planEnvironmentRecipe(shared.resolution, shared.read).recipe!;
    const base = reviewPlanningInputs(hostPlanningInputs(), profile, { overlays, selections: {}, exclusions: shared.exclusions, generated: ["pylock.toml"] });
    const ctx = { ...base.context!, platform: { status: "available" as const, value: { os: "linux", architecture: "x64" } } };
    const bound = bindHostCommands(profile, { ...base, context: ctx }, compiled.commands, "test");
    const executionInputs = bindExecutionPlanning(profile, bound, compiled.commands, recipe);
    const doc = documentFor(profile, executionInputs);
    expect(doc.plan.execution?.unresolved ?? [], JSON.stringify(doc.plan.execution?.unresolved)).toEqual([]);
    expect(doc.plan.execution?.actions.every(a => a.status === "planned")).toBe(true);
  });
});
