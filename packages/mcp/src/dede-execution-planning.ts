/** Convert an approved host recipe to declarations, never worker observations. */
import { digest, type PlanningInputs, type Profile, type ExecutionPlanningInputs } from "@cdas/dede";
import { defaultLogger } from "@cdas/core";
import { validateEnvironmentRecipe, PYTHON_IMAGES, type EnvRecipeV1 } from "@cdas/runner";
import { bindToolRequirement } from "./dede-tool-requirements.js";
import type { Stage15Command } from "./environment-execution.js";

export function bindExecutionPlanning(profile: Profile, inputs: PlanningInputs, commands: readonly Stage15Command[], recipe: EnvRecipeV1): PlanningInputs {
  const validation = validateEnvironmentRecipe(recipe);
  if (!validation.valid) throw new Error(`Invalid execution combination: ${validation.errors.join("; ")}`);
  const tools: Record<string, string> = {};
  const mapping: Record<string, Record<string, string>> = {
    node: { node: "node", "package-manager": "npm" }, python: { python: "python", "package-manager": "pip" },
    cpp: { gcc: "gcc", clang: "clang", cmake: "cmake", make: "make", node: "node" }, dotnet: { "dotnet-sdk": "dotnet" },
  };
  for (const ecosystem of recipe.ecosystems) for (const requirement of ecosystem.requirements) {
    const tool = mapping[ecosystem.name]?.[requirement.component];
    if (!tool) continue;
    const version = requirement.component === "package-manager" ? requirement.version.replace(new RegExp(`^${tool}@`), "") : requirement.version;
    if (requirement.component === "package-manager" && version === requirement.version) throw new Error("Combination package manager differs from ecosystem");
    if (tools[tool] && tools[tool] !== version) throw new Error("Combination contains conflicting tool versions");
    tools[tool] = version;
  }
  const requirements: ExecutionPlanningInputs["requirements"][number][] = [];
  if (tools.python && !tools.pip) {
    const bundled = PYTHON_IMAGES.find(image => image.python === tools.python);
    if (bundled) tools.pip = bundled.pip;
  }
  if (tools.pip && /^\d+\.\d+$/.test(tools.pip)) tools.pip += ".0";
  for (const [index, command] of commands.entries()) {
    if (!command.scope) throw new Error("Combination command lacks explicit scope");
    const exported = inputs.context?.hostCommands?.projects.flatMap(p => p.commands.map(c => ({ project: p.project, command: c }))).find(c => /^cdas:(?:build|test):/.test(c.command.id) && Number(c.command.id.split(":")[2]) === index);
    if (!exported) throw new Error("Combination command missing from source-bound adaptation");
    for (const executable of command.scope.tools) {
      const requirement = bindToolRequirement(profile, command.scope, executable, recipe);
      const tool = executable === "python3" ? "python" : executable === "ctest" ? "cmake" : executable;
      requirements.push({ project: exported.project, tool, role: requirement.key.role, actions: [exported.command.id], declarations: [], evidence: exported.command.evidence });
    }
  }
  // These opaque compatibility identities admit only this already validated recipe.
  // They do not assert measured libc versions or transferable native ABI compatibility.
  const compatibility = { libc: `image:${recipe.baseImage.reference}`, abi: `recipe:${digest(recipe)}`, isolation: "review-worker" };
  const scopedUnits = new Set(commands.flatMap(command => command.scope?.units ?? []));
  const scopedManifests = new Set(commands.flatMap(command => command.scope?.manifests ?? []));
  const projects = profile.projects.map(project => ({
    project: project.id,
    ...compatibility,
    // The inventory stays whole. An omitted project has no claim on this
    // worker's compatibility, so its tool gaps block its own group.
    isolation: scopedUnits.has(project.id) || scopedManifests.has(project.manifest.path)
      ? compatibility.isolation : `outside-recipe:${project.id}`,
  }));
  const catalogTools = { ...inputs.catalog.tools };
  const policyTools = { ...inputs.policy.tools };
  for (const [tool, version] of Object.entries(tools)) {
    catalogTools[tool] = [{ version, testedDefault: true }];
    if (!policyTools[tool]) throw new Error(`Combination tool lacks host policy: ${tool}`);
  }
  defaultLogger.event("dede.execution.tools_bound", { source_digest: profile.sourceDigest, tools, commands: commands.map(command => ({ executable: command.executable, purpose: command.scope!.purpose, projects: command.scope!.units })) }, "DEBUG");
  return { ...inputs, catalog: { revision: digest({ catalog: inputs.catalog.revision, recipe }), tools: catalogTools },
    policy: { ...inputs.policy, tools: policyTools },
    capabilities: { identity: digest({ capabilities: inputs.capabilities.identity, recipe }), tools: [...new Set([...inputs.capabilities.tools, ...Object.keys(tools)])].sort() },
    execution: { version: "1.0.0", sourceDigest: profile.sourceDigest, provider: "CDAS.approved-recipe.v1", projectChoices: {},
      projects,
      profiles: [{ id: `recipe:${digest(recipe)}`, os: "linux", architecture: "x64", libc: compatibility.libc, abi: compatibility.abi, tools }], requirements } };
}
