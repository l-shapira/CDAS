import { digest, type Profile } from "@cdas/dede";
import { defaultLogger } from "@cdas/core";
import { NODE_IMAGES, PYTHON_IMAGES, type EnvRecipeV1, type WindowsEnvironmentRecipe } from "@cdas/runner";
import type { Stage15CommandScope } from "./environment-execution.js";

export class ToolRequirementError extends Error {
  readonly correction = "resolve-bound-tool-requirement";
  constructor(readonly code: "UNSUPPORTED_TOOL" | "INVALID_OWNER" | "UNRESOLVED_VERSION" | "MANAGER_MISMATCH" | "INVALID_VERSION", message: string) { super(message); this.name = "ToolRequirementError"; }
}

/** Ecosystem is part of the key, including for otherwise generic component roles. */
type ToolKey =
  | { ecosystem: "node"; component: "node"; tool: "node"; role: "runtime" }
  | { ecosystem: "node"; component: "package-manager"; tool: "npm"; role: "package-manager" }
  | { ecosystem: "python"; component: "python"; tool: "python3"; role: "runtime" }
  | { ecosystem: "python"; component: "package-manager"; tool: "pip"; role: "package-manager" }
  | { ecosystem: "dotnet"; component: "dotnet-sdk"; tool: "dotnet"; role: "sdk" }
  | { ecosystem: "cpp"; component: "gcc"; tool: "gcc"; role: "compiler" }
  | { ecosystem: "cpp"; component: "clang"; tool: "clang"; role: "compiler" }
  | { ecosystem: "cpp"; component: "cmake"; tool: "cmake" | "ctest"; role: "build-system" }
  | { ecosystem: "cpp"; component: "make"; tool: "make"; role: "build-system" }
  | { ecosystem: "cpp"; component: "node"; tool: "node"; role: "runtime" };
const keys = [
  { ecosystem: "node", component: "node", tool: "node", role: "runtime" },
  { ecosystem: "node", component: "package-manager", tool: "npm", role: "package-manager" },
  { ecosystem: "python", component: "python", tool: "python3", role: "runtime" },
  { ecosystem: "python", component: "package-manager", tool: "pip", role: "package-manager" },
  { ecosystem: "dotnet", component: "dotnet-sdk", tool: "dotnet", role: "sdk" },
  { ecosystem: "cpp", component: "gcc", tool: "gcc", role: "compiler" },
  { ecosystem: "cpp", component: "clang", tool: "clang", role: "compiler" },
  { ecosystem: "cpp", component: "cmake", tool: "cmake", role: "build-system" },
  { ecosystem: "cpp", component: "cmake", tool: "ctest", role: "build-system" },
  { ecosystem: "cpp", component: "make", tool: "make", role: "build-system" },
  { ecosystem: "cpp", component: "node", tool: "node", role: "runtime" },
] as const satisfies readonly ToolKey[];

export interface BoundToolRequirement {
  id: string;
  projects: string[];
  sourceDigest: Profile["sourceDigest"];
  group: string;
  key: ToolKey;
  expected: string;
  provisioningIdentity: string;
  probeArgv: string[];
}

/** The core uses three numeric components; retain pip's measured spelling separately. */
export function planningToolVersion(requirement: Pick<BoundToolRequirement, "key" | "expected">): string {
  return requirement.key.tool === "pip" && /^\d+\.\d+$/.test(requirement.expected) ? `${requirement.expected}.0` : requirement.expected;
}

/** Pure lookup. Scheduling cannot change its answer. Never selects by role alone. */
export function bindToolRequirement(profile: Profile, scope: Stage15CommandScope, tool: string,
  provisioning: EnvRecipeV1 | WindowsEnvironmentRecipe | undefined, primary?: { tool: string; selected: string | null }): BoundToolRequirement {
  const key = keys.find(key => key.tool === tool);
  if (!key || !scope.tools.includes(tool)) throw new ToolRequirementError("UNSUPPORTED_TOOL", `Unsupported executable tool identity: ${tool}`);
  const projects = scope.units.map(unit => {
    const manifest = unit.slice(unit.indexOf(":") + 1);
    const exact = profile.projects.filter(p => p.id === unit);
    const candidates = exact.length ? exact : profile.projects.filter(p => p.manifest.path === manifest);
    if (candidates.length !== 1 || !scope.manifests.includes(manifest)) throw new ToolRequirementError("INVALID_OWNER", "Tool requirement has no unique bound project owner");
    return candidates[0]!.id;
  }).sort();
  if (!projects.length || new Set(projects).size !== projects.length) throw new ToolRequirementError("INVALID_OWNER", "Tool requirement has invalid project scope");
  const versions = provisioning?.ecosystems.filter(e => e.name === key.ecosystem || key.tool === "node" && e.name === "cpp").flatMap(e => {
    if ("requirements" in e) {
      const declared = e.requirements.filter(r => r.component === key.component).map(r => r.version);
      if (!declared.length && key.tool === "pip") {
        const runtime = e.requirements.find(r => r.component === "python")?.version;
        return PYTHON_IMAGES.filter(image => image.python === runtime).map(image => `pip@${image.pip}`);
      }
      return declared;
    }
    return key.tool === "npm" ? NODE_IMAGES.filter(n => n.version === e.nodeVersion).map(n => n.package_manager)
      : key.component === "cmake" ? e.cmakeVersion ? [e.cmakeVersion] : []
        : key.tool === "node" ? e.nodeVersion ? [e.nodeVersion] : []
          : key.tool === "dotnet" ? [e.sdkVersion] : key.tool === "python3" && e.pythonVersion ? [e.pythonVersion] : [];
  }) ?? (key.tool === "npm" && primary?.tool === "node" ? NODE_IMAGES.filter(n => n.version === primary.selected).map(n => n.package_manager) : []);
  const candidates = [...new Set(versions)];
  if (candidates.length !== 1) throw new ToolRequirementError("UNRESOLVED_VERSION", `Exact ${key.ecosystem}/${key.tool}/${key.component} identity is unresolved`);
  const version = candidates[0]!;
  if (key.role === "package-manager" && !version.startsWith(`${key.tool}@`)) throw new ToolRequirementError("MANAGER_MISMATCH", `Wrong manager in ${key.ecosystem}/${key.tool} requirement`);
  const expected = key.role === "package-manager" ? version.slice(key.tool.length + 1) : version;
  if (!/^\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?$/.test(expected)) throw new ToolRequirementError("INVALID_VERSION", `Invalid exact tool version for ${key.ecosystem}/${key.tool}`);
  const value = { projects, sourceDigest: profile.sourceDigest, group: scope.group, key, expected,
    provisioningIdentity: digest(provisioning ?? { primary }), probeArgv: key.tool === "pip" ? ["python3", "-I", "-m", "ensurepip", "--version"] : [key.tool, "--version"] };
  defaultLogger.event("dede.execution.tool_requirement_bound", { source_digest: profile.sourceDigest, tool: key.tool, component: key.component, expected, projects, group: scope.group }, "DEBUG");
  return { id: `tool:${digest(value)}`, ...value };
}
