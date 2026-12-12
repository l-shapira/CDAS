import { existsSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson, LimitExceededError, logSwallowed, readJsonBounded } from "@cdas/core";
import { detectNativeDependencies, listZipNames } from "@cdas/runner";
import { createReader, defaultPolicy, InventoryError, loadPolicy, PolicyError, runInventory, type LoadedPolicy } from "@cdas/repo-intel";
import { GitSafetyError } from "@cdas/store";
import { runLogLogger } from "./run-log.js";
import { findingsScope, isFindingsPath, logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary, matchesFindingsBinding } from "./stage0.js";

/**
 * `cdas_inventory` (Stage 4a): deterministic, read-only repository inventory. It reads source, project metadata,
 * routing declarations, configuration and specification files; it never executes repository code, installs
 * dependencies or launches package scripts. The CDAS policy comes from CDAS's own `policy/cdas.policy.json`
 * (CDAS-controlled; never from the MCP client); without it the built-in policy (no ceilings) applies.
 */

export const CDAS_POLICY_FILE = join(fileURLToPath(new URL(".", import.meta.url)), "..", "..", "..", "policy", "cdas.policy.json");

export function cdasPolicy(path: string = CDAS_POLICY_FILE): LoadedPolicy {
  if (!existsSync(path)) {
    const base = defaultPolicy();
    return {
      ...base,
      policy: {
        ...base.policy,
        value_inventory: {
          ...base.policy.value_inventory,
          infer_default_envelopes: true,
        },
      },
    };
  }
  const loaded = loadPolicy(readJsonBounded(path) as unknown, `cdas:${path}`);
  return {
    ...loaded,
    policy: {
      ...loaded.policy,
      value_inventory: {
        ...loaded.policy.value_inventory,
        infer_default_envelopes: loaded.policy.value_inventory.infer_default_envelopes ?? true,
      },
    },
  };
}

export interface InventoryArgs { root: string; deny?: string[] | undefined }

export function inventoryTool(args: InventoryArgs): { ok: true; text: string } | { ok: false; text: string } {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  let stage0;
  try { stage0 = requireStage0Dede(args.root); }
  catch (e) { return { ok: false, text: `STAGE0_DEDE_EXPORT_UNAVAILABLE: ${e instanceof Error ? e.message : String(e)}` }; }
  logStage0DedeConsumption(stage0, "repository-inventory", "project records and source ownership");
  try {
    const scope = findingsScope(stage0, args.deny);
    const { inventory, binding } = runInventory(args.root, { scope, policy: cdasPolicy() });
    // Stage 10.10: native dependencies found by reading the text; listed only when there are some, never a gate.
    let native: ReturnType<typeof detectNativeDependencies>["items"] = [];
    let nativeStatus: "OBSERVED" | "UNAVAILABLE" = "OBSERVED";
    try {
      const reader = createReader(args.root, binding);
      native = detectNativeDependencies({ paths: reader.files, read: (p) => reader.read(p), listZip: (p) => listZipNames(join(args.root, p)) }).items;
    } catch (e) { nativeStatus = "UNAVAILABLE"; logSwallowed("inventory.inventory_tool_failed", e); /* detection is a note, never a gate */ }
    if (!matchesFindingsBinding(stage0, binding)) return { ok: false, text: "STALE_STAGE0_EXPORT: inventory source binding differs from the Stage 0 DEDE export" };
    const projects = stage0.dede!.projects.map(project => project.details && stage0.findings_path
      ? { ...project, details: { ...project.details, files: project.details.files.filter(file => isFindingsPath(stage0, file.path)),
        changedFiles: project.details.changedFiles.filter(path => isFindingsPath(stage0, path)) } }
      : project);
    return { ok: true, text: canonicalJson({ ...inventory, inventory: { ...inventory.inventory, projects },
      dede_discovery: stage0DiscoverySummary(stage0),
      ...(native.length > 0 || nativeStatus === "UNAVAILABLE" ? { native_dependencies: { provider: "CDAS native dependency observation", status: nativeStatus, items: native } } : {}) }) };
  } catch (e) {
    // Explicit, typed refusals; never a partial inventory.
    if (e instanceof GitSafetyError || e instanceof InventoryError || e instanceof LimitExceededError || e instanceof PolicyError) {
      runLogLogger.event("mcp.inventory.refused", { error: e.message }, "WARN");
      return { ok: false, text: e.message };
    }
    throw e;
  }
}
