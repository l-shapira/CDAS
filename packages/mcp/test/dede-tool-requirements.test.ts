import { beforeAll, expect, it } from "vitest";
import { digestBytes, type Profile } from "@cdas/dede";
import { discoverEnvironment, planEnvironmentRecipe, resolveEnvironment, type EnvRecipeV1 } from "@cdas/runner";
import { bindToolRequirement, planningToolVersion } from "../src/dede-tool-requirements.js";
import type { Stage15CommandScope } from "../src/environment-execution.js";

let recipe: EnvRecipeV1;
const reference = { path: "web/package.json", digest: digestBytes("bound manifest"), key: "" };
const profile = { sourceDigest: digestBytes("bound source"), projects: [{ id: "web", manifest: reference }] } as Profile;
const scope: Stage15CommandScope = { units: ["node:web/package.json"], manifests: [reference.path], cwd: ".", purpose: "build", group: "review-worker", tools: ["npm"] };
beforeAll(() => {
  const files: Record<string, string> = { "web/package.json": '{"name":"web","engines":{"node":"26.12.1"},"packageManager":"npm@11.20.0"}', "api/pyproject.toml": '[project]\nname="api"\nversion="1.0.0"', "api/.python-version": "3.14.8" };
  const read = (path: string) => files[path] ?? null;
  const plan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read), read);
  expect(plan.status, JSON.stringify(plan)).toBe("READY_FOR_FETCH");
  recipe = plan.recipe!;
  recipe.ecosystems.find(p => p.name === "python")!.requirements.push({ component: "package-manager", version: "pip@26.2.1", sources: ["cdas.env_defaults.v1#python-bundled-pip"], installMethod: "base-image", artifactIds: ["base-image"] });
});
it("distinguishes npm and pip by complete identities irrespective of ecosystem or requirement order", () => {
  for (const reverse of [false, true]) {
    const input = structuredClone(recipe);
    if (reverse) { input.ecosystems.reverse(); for (const p of input.ecosystems) p.requirements.reverse(); }
    const npm = bindToolRequirement(profile, scope, "npm", input);
    const pip = bindToolRequirement(profile, { ...scope, tools: ["pip"] }, "pip", input);
    expect(npm).toMatchObject({ projects: ["web"], sourceDigest: profile.sourceDigest, group: "review-worker", key: { ecosystem: "node", tool: "npm", role: "package-manager" }, expected: "11.20.0", probeArgv: ["npm", "--version"] });
    expect(pip).toMatchObject({ key: { ecosystem: "python", tool: "pip", role: "package-manager" }, expected: "26.2.1", probeArgv: ["python3", "-I", "-m", "ensurepip", "--version"] });
    expect(npm.id).not.toBe(pip.id);
  }
});
it("rejects cross-ecosystem substitution, manager mismatch, ambiguous versions and unowned tools", () => {
  const absent = structuredClone(recipe); absent.ecosystems = absent.ecosystems.filter(e => e.name !== "node");
  expect(() => bindToolRequirement(profile, scope, "npm", absent)).toThrow("unresolved");
  const wrong = structuredClone(recipe); wrong.ecosystems.find(e => e.name === "node")!.requirements.find(r => r.component === "package-manager")!.version = "pip@26.2.1";
  expect(() => bindToolRequirement(profile, scope, "npm", wrong)).toThrow("Wrong manager");
  const ambiguous = structuredClone(recipe); ambiguous.ecosystems.find(e => e.name === "node")!.requirements.push({ component: "package-manager", version: "npm@99.0.0", sources: [], installMethod: "base-image", artifactIds: ["base-image"] });
  expect(() => bindToolRequirement(profile, scope, "npm", ambiguous)).toThrow("unresolved");
  expect(() => bindToolRequirement(profile, { ...scope, units: ["python:missing/pyproject.toml"] }, "npm", recipe)).toThrow("owner");
  expect(() => bindToolRequirement(profile, scope, "arbitrary-shell", recipe)).toThrow("Unsupported");
});
it("maps two-component bundled pip versions without altering their measured identity", () => {
  const input = structuredClone(recipe);
  const python = input.ecosystems.find(e => e.name === "python")!;
  python.requirements.find(r => r.component === "package-manager")!.version = "pip@24.0";
  const bound = bindToolRequirement(profile, { ...scope, tools: ["pip"] }, "pip", input);
  expect(bound.expected).toBe("24.0");
  expect(planningToolVersion(bound)).toBe("24.0.0");
  expect(planningToolVersion(bindToolRequirement(profile, scope, "npm", input))).toBe("11.20.0");
});
