import { expect, it } from "vitest";
import { digest, exportBundle, loadBundle, prepareDispatch } from "@cdas/dede";
import { ENV_DEFAULTS, NODE_IMAGES, planEnvironmentRecipe } from "@cdas/runner";
import { createReader, runInventory } from "@cdas/repo-intel";
import { fixtureRepo } from "../../store/test/helpers.js";
import { captureReviewStage0, contextFor, dedeScope, documentFor, hostPlanningInputs } from "../src/dede.js";
import { cdasPolicy } from "../src/inventory.js";
import { bindHostCommands, compileReviewCommands, environmentFallbackGroups, resolveReviewEnvironment } from "../src/environment-resolution.js";
import { bindExecutionPlanning } from "../src/dede-execution-planning.js";
import { withReviewExport } from "./dede-test-context.js";

it("keeps a workspace with its install project while splitting independent packages in one ecosystem", async () => {
  const root = fixtureRepo({
    "workspace/package.json": JSON.stringify({ name: "workspace", workspaces: ["member"] }),
    "workspace/member/package.json": JSON.stringify({ name: "member", scripts: { build: "node build.cjs" } }),
    "workspace/member/build.cjs": "console.log(42)",
    "unrelated/package.json": JSON.stringify({ name: "unrelated", scripts: { build: "node build.cjs" } }),
    "unrelated/build.cjs": "console.log(7)",
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  expect(environmentFallbackGroups(profile, shared.resolution.units)).toEqual(expect.arrayContaining([
    expect.objectContaining({ units: ["node:workspace/member/package.json", "node:workspace/package.json"] }),
    expect.objectContaining({ units: ["node:unrelated/package.json"] }),
  ]));
});

async function fixture() {
  const root = fixtureRepo({
    "web/package.json": JSON.stringify({ name: "web", engines: { node: ENV_DEFAULTS.node.version }, scripts: { build: "node build.cjs", test: "node --test --test-reporter=tap" } }),
    "web/package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "web", engines: { node: ENV_DEFAULTS.node.version } } } }), "web/build.cjs": "console.log(42)",
    "api/pyproject.toml": '[project]\nname="api"\nversion="1.0.0"\n', "api/.python-version": "3.14.8", "api/test_value.py": "def test_value(): assert 6*7 == 42",
    "native/CMakeLists.txt": 'cmake_minimum_required(VERSION 3.20)\nproject(demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\n', "native/main.cpp": "int main() { return 0; }",
    "service/app.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><CdasArtifactReference Include="../web/dist/site.json" Project="../web/package.json" Path="../web/dist/site.json" /></ItemGroup></Project>', "service/App.cs": "class App {}",
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  const recipe = planEnvironmentRecipe(shared.resolution, shared.read);
  expect(recipe.status, JSON.stringify(recipe.blockers)).toBe("READY_FOR_FETCH");
  const commands = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands;
  const base = hostPlanningInputs();
  const bound = bindHostCommands(profile, { ...base, context: { ...base.context!, platform: { status: "available", value: { os: "linux", architecture: "x64" } } } }, commands, "test");
  return { profile, commands, bound, recipe: recipe.recipe! };
}

it("cold-loads one declared four-language combination while preserving unresolved acquisition and parser gaps", async () => {
  const f = await fixture();
  const inputs = bindExecutionPlanning(f.profile, f.bound, f.commands, f.recipe);
  expect(digest(inputs.policy)).toBe(digest(f.bound.policy));
  const document = documentFor(f.profile, inputs);
  const execution = document.plan.execution!;
  expect(execution.groups).toHaveLength(1);
  expect(execution.groups[0]!.status, JSON.stringify(execution)).toBe("planned");
  expect(execution.groups[0]!.projects).toHaveLength(4);
  expect(execution.unresolved.some(reason => reason.includes("dependencies requires resolution"))).toBe(true);
  expect(execution.actions.some(action => action.status === "blocked")).toBe(true);
  expect(execution.tools.find(t => t.selection.tool === "npm")?.selection.selected).toBe(NODE_IMAGES.find(image => image.version === ENV_DEFAULTS.node.version)!.package_manager.replace("npm@", ""));
  expect(execution.tools.find(t => t.selection.tool === "pip")?.selection.selected).toBe("26.2.1");
  const context = contextFor(document), options = { artifacts: { scopeIdentity: context.scopeIdentity, async read() { return { status: "absent" as const, reason: "Planning fixture" }; } } };
  const exported = await exportBundle(document, context, options);
  const { bundle } = await loadBundle(exported.json, context, options);
  expect(bundle.document.plan.execution).toEqual(execution);
  expect(bundle.document.reconciliation.observations).toEqual([]);
  const command = document.plan.recipes.flatMap(r => r.commands).find(c => execution.actions.find(a => a.command === c.id)?.status === "planned")!;
  expect(command).toBeDefined();
  expect(() => prepareDispatch(bundle, command.id, { context, authorized: true, currentBinding: f.profile.inventory.binding, completedPrerequisites: command.prerequisites })).toThrow("scoped tool observations");
});

it("binds an explicit frontend artifact declaration to producer-first backend actions", async () => {
  const f = await fixture();
  const edge = f.profile.discovery!.relationships.find(relationship => relationship.kind === "artifact");
  expect(edge, JSON.stringify(f.profile.discovery?.relationships)).toBeDefined();
  expect(edge!.resolution).toMatchObject({ status: "available" });
  const document = documentFor(f.profile, bindExecutionPlanning(f.profile, f.bound, f.commands, f.recipe));
  const execution = document.plan.execution!;
  const producerCommand = document.plan.recipes.find(recipe => recipe.project === edge!.resolution.value)?.commands.find(command => command.purpose === "build");
  const producer = execution.actions.find(action => action.command === producerCommand?.id);
  const consumer = execution.actions.find(action => action.project === "dotnet:service/app.csproj" && !!producer && action.prerequisites.includes(producer.command));
  expect(producer, JSON.stringify(execution.actions)).toBeDefined();
  expect(consumer, JSON.stringify(execution.actions)).toBeDefined();
  expect(consumer!.prerequisites).toContain(producer!.command);
  expect(execution.order.indexOf(producer!.id)).toBeLessThan(execution.order.indexOf(consumer!.id));
});

it("rejects foreign command ownership and invalid recipe managers before admitting a combination", async () => {
  const f = await fixture();
  const commands = structuredClone(f.commands); commands[0]!.scope!.units = ["node:foreign/package.json"];
  expect(() => bindExecutionPlanning(f.profile, f.bound, commands, f.recipe)).toThrow("owner");
  const recipe = structuredClone(f.recipe);
  recipe.ecosystems.find(e => e.name === "node")!.requirements.find(r => r.component === "package-manager")!.version = "pip@26.2.1";
  expect(() => bindExecutionPlanning(f.profile, f.bound, f.commands, recipe)).toThrow();
  const changed = structuredClone(f.bound); changed.userChoices = { ...changed.userChoices, node: "99.0.0" };
  const plan = documentFor(f.profile, bindExecutionPlanning(f.profile, changed, f.commands, f.recipe)).plan.execution!;
  expect(plan.groups.some(g => g.status === "blocked")).toBe(true);
});
