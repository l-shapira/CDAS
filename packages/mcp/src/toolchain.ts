import { baselineToolchainInventory, createToolchainManager, NODE_IMAGES, type EnvResolution, type ToolchainManager } from "@cdas/runner";
import { resolveCacheRoot } from "./cache-root.js";

export interface ReviewToolchain {
  component_id: string;
  requested_version: string | null;
  selected_version: string;
  executed_version: string | null;
  image_digest?: string | null;
  relationship: "EXACT" | "USER_SELECTED" | "SUBSTITUTED";
}

export const reviewToolchainManager = () => createToolchainManager(resolveCacheRoot());

/** Apply the operation's immutable selection snapshot before either Windows or Linux recipe planning. */
export function applyToolchainSelections(resolution: EnvResolution, selections: Readonly<Record<string, string>>): { resolution: EnvResolution; records: ReviewToolchain[] } {
  const records: ReviewToolchain[] = [];
  const catalog = baselineToolchainInventory();
  const names: Record<string, string> = { node: "Node.js", python: "Python", gcc: "GCC", "dotnet-sdk": ".NET SDK" };
  const units = resolution.units.map((unit) => ({ ...unit, components: unit.components.map((component) => {
    const matches = catalog.filter((b) => b.name === names[component.name] && b.version === component.version);
    const baseline = matches.find((b) => selections[b.id] !== undefined) ?? matches.find((b) => b.platform === "linux/amd64");
    if (!baseline) return component;
    const selected = selections[baseline.id] ?? component.version!;
    const requested = component.requested_version ?? (component.decided_by && component.decided_by !== "default" ? component.version : null);
    records.push({ component_id: baseline.id, requested_version: requested, selected_version: selected, executed_version: null, relationship: requested && requested !== selected ? "SUBSTITUTED" : selections[baseline.id] ? "USER_SELECTED" : "EXACT" });
    return { ...component, version: selected, selected_version: selected, reasons: [...component.reasons, ...(selected !== component.version ? [`Toolchain Manager selected ${selected}; resolver requested ${component.version}`] : [])] };
  }) }));
  // npm is bundled in the selected Node image; retain its exact matching version.
  for (const unit of units) {
    const python = unit.components.find((c) => c.name === "python")?.version;
    if (python && records.some((r) => r.component_id.startsWith("python-") && selections[r.component_id])) {
      const [major, minor] = python.split(".");
      unit.components = unit.components.map((c) => c.name === "python-abi" ? { ...c, version: `cp${major}${minor}` } : c);
    }
    const version = unit.components.find((c) => c.name === "node")?.version;
    const node = NODE_IMAGES.find((n) => n.version === version);
    if (node && records.some((r) => r.component_id.startsWith("node-") && selections[r.component_id])) {
      unit.components = unit.components.map((c) => c.name === "package-manager" && c.decided_by === "default" ? { ...c, version: node.package_manager } : c);
    }
  }
  return { resolution: { ...resolution, units }, records };
}

export async function verifyReviewSelections(manager: ToolchainManager, selections: Readonly<Record<string, string>>, records: readonly ReviewToolchain[]): Promise<string | null> {
  for (const record of records) {
    if (!selections[record.component_id]) continue;
    const resolved = await manager.resolve(record.component_id, record.selected_version);
    if (!resolved.ok) return `${resolved.error.code}: ${resolved.error.message}`;
  }
  return null;
}
