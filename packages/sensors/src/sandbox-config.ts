import { loadSandboxConfig, SANDBOX_CONFIG_PATH, type DockerCli, type LoadedSandboxConfig } from "@cdas/runner";
import type { SourceBinding } from "@cdas/store";
import type { SensorSandbox } from "./tool.js";

/**
 * Production source of `SensorContext.sandbox` (Stage 8a, user decision 2026-10-12): the repository's `.cdas/sandbox.json`,
 * validated against CDAS policy by @cdas/runner. This is declarative input only. It is accepted only if the file is part
 * of the bound subject with the bound hash (a config changed after binding is refused), and it never establishes
 * containment: execution still probes the daemon, image and limits before anything runs.
 */
export interface ResolvedSandbox {
  /** Present only when the configuration is CONFIGURED and bound. Absent => callers must not execute anything. */
  sandbox: SensorSandbox | null;
  load: LoadedSandboxConfig;
  /** Why no sandbox is available, or empty. Each entry begins with CONTAINMENT_UNAVAILABLE. */
  reasons: string[];
}

export function resolveSensorSandbox(root: string, binding: SourceBinding, scratchParent: string, cli?: DockerCli): ResolvedSandbox {
  const load = loadSandboxConfig(root);
  const refuse = (why: string): ResolvedSandbox => ({ sandbox: null, load, reasons: [`CONTAINMENT_UNAVAILABLE: ${why}`] });
  if (load.status !== "CONFIGURED" || load.config === null) return refuse(`sandbox configuration ${load.status}: ${load.problems.map((p) => p.message).join("; ")}`);
  const bound = binding.files.find((f) => f.path === SANDBOX_CONFIG_PATH);
  if (bound === undefined) return refuse(`${SANDBOX_CONFIG_PATH} is not part of the bound subject (excluded by scope or added after binding); a configuration that is not bound is not used`);
  if (bound.sha256 !== load.file_sha256) return refuse(`${SANDBOX_CONFIG_PATH} changed after binding (bound ${bound.sha256}, on disk ${load.file_sha256})`);
  return { sandbox: { config: load.config, scratchParent, ...(cli ? { cli } : {}) }, load, reasons: [] };
}
