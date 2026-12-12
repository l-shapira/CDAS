import { beforeAll, describe, expect, it } from "vitest";
import { createReader, runInventory } from "@cdas/repo-intel";
import { captureReviewStage0, dedePolicyIdentity, dedeScope, hostPlanningInputs, documentFor, withDedeReview } from "../src/dede.js";
import { bindHostCommands, compileReviewCommands, resolveReviewEnvironment, orderedHostCommandIndexes } from "../src/environment-resolution.js";
import { cdasPolicy } from "../src/inventory.js";
import { fixtureRepo } from "../../store/test/helpers.js";
import type { Profile } from "@cdas/dede";
import type { Stage15Command } from "../src/environment-execution.js";
import { planCommands, renderTestHarness } from "../src/environment-execution.js";
import { discoverEnvironment, resolveEnvironment } from "@cdas/runner";
import { withStage0 } from "../src/stage0.js";

let profile: Profile, commands: Stage15Command[];
beforeAll(async () => {
  const root = fixtureRepo({ "one/package.json": '{"name":"one","scripts":{"build":"node build.cjs","test":"node --test"}}', "two/package.json": '{"name":"two","scripts":{"build":"node build.cjs","test":"node --test"}}', "one/build.cjs": "", "two/build.cjs": "" });
  const intake = await captureReviewStage0(root); profile = intake.dede!;
  await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile, policyIdentity: dedePolicyIdentity() }, () => {
    const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
    const shared = resolveReviewEnvironment(createReader(root, binding), {});
    commands = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands;
  }));
}, 120000);

describe("producer-bound command scopes", () => {
  it("keeps a single child harness stable when its workspace root has no runnable source", () => {
    const files: Record<string, string> = { "package.json": '{"name":"workspace","private":true,"workspaces":["packages/*"]}', "packages/child/package.json": '{"name":"child"}', "packages/child/src/util.js": "module.exports = 42" };
    const read = (path: string) => files[path] ?? null;
    const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read);
    const planned = planCommands(resolution, "test", Object.keys(files), read);
    expect(planned.harnesses).toHaveLength(1);
    expect(planned.harness?.harness_path).toBe(".cdas-test-harness.cjs");
    expect(planned.harness?.inspected_modules).toEqual(["packages/child/src/util.js"]);
    expect(planned.commands).toHaveLength(1);
    expect(planned.commands[0]!.scope?.units).toEqual(["node:packages/child/package.json"]);
  });
  it("binds inferred Node and Python owners to their source indicators without widening manifest scope", async () => {
    const root = fixtureRepo({ "app.js": "module.exports = 42", "calc.py": "value = 42" });
    const intake = await captureReviewStage0(root), inferred = intake.dede!;
    let planned: Stage15Command[] = [];
    await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: inferred, policyIdentity: dedePolicyIdentity() }, () => {
      const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
      const shared = resolveReviewEnvironment(createReader(root, binding), {});
      planned = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands;
    }));
    expect(inferred.projects.some(p => p.details?.ecosystem === "npm" && p.manifest.path === "app.js")).toBe(true);
    expect(inferred.discovery?.associations.some(a => a.files.some(f => f.path === "app.js" && f.status === "ambiguous"))).toBe(true);
    expect(planned.length).toBeGreaterThanOrEqual(1);
    const bound = bindHostCommands(inferred, hostPlanningInputs(), planned, "test").context!.hostCommands!.projects;
    for (const project of bound) for (const command of project.commands) {
      expect(command.evidence).toEqual([inferred.projects.find(p => p.id === project.project)!.manifest]);
    }
    const widened = structuredClone(planned); widened[0]!.scope!.manifests.push("unowned/package.json");
    expect(() => bindHostCommands(inferred, hostPlanningInputs(), widened, "test")).toThrow("manifest or purpose");
  });
  it("exports a dependency-free workspace harness without inventing an install prerequisite", async () => {
    const root = fixtureRepo({ "package.json": '{"name":"workspace","private":true,"workspaces":["packages/*"]}', "packages/child/package.json": '{"name":"child"}', "packages/child/src/util.js": "module.exports = 42" });
    const intake = await captureReviewStage0(root), captured = intake.dede!;
    let planned: Stage15Command[] = [];
    await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: captured, policyIdentity: dedePolicyIdentity() }, () => {
      const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
      const shared = resolveReviewEnvironment(createReader(root, binding), {});
      planned = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands;
    }));
    const exported = bindHostCommands(captured, hostPlanningInputs(), planned, "test").context!.hostCommands!.projects.flatMap(p => p.commands);
    expect(exported).toHaveLength(1);
    expect(exported[0]!.purpose).toBe("test");
    expect(exported[0]!.prerequisites).toEqual([`${captured.projects.find(p => p.manifest.path === "packages/child/package.json")!.id}:runtime`]);
  });
  it("gives nested Python harnesses distinct owners, bound inputs and isolated import roots", () => {
    const files: Record<string, string> = { "pyproject.toml": '[project]\nname="outer"\nversion="1.0.0"', "test_outer.py": "def test_outer(): assert True", "nested/pyproject.toml": '[project]\nname="nested"\nversion="1.0.0"', "nested/test_inner.py": "def test_inner(): assert True" };
    const read = (path: string) => files[path] ?? null;
    const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read);
    const planned = planCommands(resolution, "test", Object.keys(files), read);
    expect(planned.commands).toHaveLength(2);
    expect(planned.harnesses).toHaveLength(2);
    expect(new Set(planned.harnesses!.map(h => h.harness_path)).size).toBe(2);
    for (const harness of planned.harnesses!) {
      expect(harness.discovered_runners).toHaveLength(1);
      expect(renderTestHarness(harness)).toContain("import importlib");
      const command = planned.commands.find(c => c.args.includes(harness.harness_path))!;
      expect(command.scope?.units).toHaveLength(1);
    }
  });
  it("retains the exact owning manifests for nested same-language projects", () => {
    expect(commands.length).toBe(4);
    for (const command of commands) {
      expect(command.scope?.units).toHaveLength(1);
      expect(command.scope?.manifests).toEqual([`${command.args[1]}/package.json`]);
    }
    const document = documentFor(profile, bindHostCommands(profile, hostPlanningInputs(), commands, "test"));
    for (const recipe of document.plan.recipes) for (const command of recipe.commands) {
      expect(command.evidence).toEqual([profile.projects.find(p => p.id === recipe.project)!.manifest]);
      expect(command.argv).toContain(recipe.project);
    }
  });
  it("orders dependent actions within each project without inventing a dependency between independent projects", () => {
    const context = bindHostCommands(profile, hostPlanningInputs(), commands, "test").context!.hostCommands!;
    const groups = context.projects.filter(p => p.commands.length);
    expect(groups).toHaveLength(2);
    for (const group of groups) {
      expect(group.commands[0]!.prerequisites).toEqual([`${group.project}:runtime`]);
      expect(group.commands[1]!.prerequisites).toContain(group.commands[0]!.id);
      expect(group.commands.flatMap(c => c.prerequisites)).not.toContain(groups.find(g => g !== group)!.commands[1]!.id);
    }
  });
  it("rejects unowned, forged, duplicate and escaping command scopes before export", () => {
    const command = commands[0]!;
    const { scope: _scope, ...unowned } = command;
    expect(() => bindHostCommands(profile, hostPlanningInputs(), [unowned], "test")).toThrow("explicit");
    for (const scope of [{ ...command.scope!, units: ["node:missing/package.json"] }, { ...command.scope!, units: [...command.scope!.units, ...command.scope!.units] }, { ...command.scope!, cwd: "../outside" }]) expect(() => bindHostCommands(profile, hostPlanningInputs(), [{ ...command, scope }], "test")).toThrow();
  });
  it("orders a declared producer before its consumer and refuses an omitted required producer", () => {
    const consumer = profile.projects.find(p => p.root === "one")!, producer = profile.projects.find(p => p.root === "two")!;
    const related: Profile = { ...profile, discovery: { ...profile.discovery!, relationships: [{ id: "declared-build", source: consumer.id, target: producer.manifest.path, kind: "build", required: true, resolution: { status: "available", value: producer.id }, evidence: [consumer.manifest] }] } };
    const inputs = bindHostCommands(related, hostPlanningInputs(), commands, "test");
    const exported = inputs.context!.hostCommands!.projects.flatMap(p => p.commands);
    const order = orderedHostCommandIndexes(exported);
    expect(order.indexOf(2)).toBeLessThan(order.indexOf(0));
    expect(() => bindHostCommands(related, hostPlanningInputs(), commands.filter(c => c.scope!.manifests[0] === "one/package.json"), "test")).toThrow("producer");
  });
  it("requires the shared lock owner's install before a workspace member action", () => {
    const root = profile.projects.find(p => p.root === "one")!, member = profile.projects.find(p => p.root === "two")!;
    const associated: Profile = { ...profile, projects: profile.projects.map(p => p.id === member.id ? { ...p, dependencies: [{ name: "required-package", relationship: "direct", constraint: "1.0.0", version: null, integrity: null, location: null, evidence: p.manifest }] } : p), discovery: { ...profile.discovery!, associations: profile.discovery!.associations.map(a => a.project === member.id ? { ...a, installProject: { status: "available", value: root.id } } : a) } };
    const install = { ...commands[0]!, args: ["--prefix", "one", "ci"], text: "npm --prefix one ci", scope: { ...commands[0]!.scope!, purpose: "install" as const } };
    const selected = [...commands.filter(c => c.scope!.manifests[0] === "two/package.json"), install];
    const exported = bindHostCommands(associated, hostPlanningInputs(), selected, "test").context!.hostCommands!.projects.flatMap(p => p.commands);
    expect(orderedHostCommandIndexes(exported)[0]).toBe(2);
    expect(() => bindHostCommands(associated, hostPlanningInputs(), selected.slice(0, 2), "test")).toThrow("workspace installation");
  });
});
