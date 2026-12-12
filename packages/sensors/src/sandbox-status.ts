import { hashJson, noopLogger, type Logger } from "@cdas/core";
import { DEFAULT_SANDBOX, NODE_IMAGES, probeSandbox, SANDBOX_CONFIG_PATH, type LoadedSandboxConfig, type ProbeResult } from "@cdas/runner";
import { computeBinding, type ScopeSpec } from "@cdas/store";
import { resolveSensorSandbox } from "./sandbox-config.js";

export const SANDBOX_STATUS_SCHEMA = "cdas.sandbox_status.v1" as const;

export interface SandboxStatus {
  schema: typeof SANDBOX_STATUS_SCHEMA;
  /** AVAILABLE only when the configuration is bound AND the independent probe verified every isolation check. */
  status: "AVAILABLE" | "UNAVAILABLE";
  subject_hash: string;
  config: LoadedSandboxConfig;
  bound: boolean;
  probe: Pick<ProbeResult, "available" | "image" | "checks" | "reasons"> | null;
  reasons: string[];
  note: string;
}

/**
 * Inspect the sandbox configuration and verify containment WITHOUT running anything from the reviewed repository.
 * The only process started is the CDAS-owned in-container probe; the repository contributes data only.
 */
export async function sandboxStatus(root: string, opts: { deny?: readonly string[]; scratchParent: string; logger?: Logger }): Promise<SandboxStatus> {
  const logger = opts.logger ?? noopLogger;
  const scope: ScopeSpec = { allow: ["**"], deny: ["node_modules/", "**/node_modules/", ...(opts.deny ?? [])], tools: ["cdas.sandbox"] };
  const binding = computeBinding({
    root, scope, env: {}, components: { rule_set: "none", policy: "none", context: "none", config: hashJson({ tool: "cdas.sandbox_status" }) },
    tools: [],
  });
  const r = resolveSensorSandbox(root, binding, opts.scratchParent);
  const base = { schema: SANDBOX_STATUS_SCHEMA as typeof SANDBOX_STATUS_SCHEMA, subject_hash: binding.subject_hash, config: r.load, bound: r.load.status === "CONFIGURED" && r.sandbox !== null };
  const note = "AVAILABLE means the configuration is valid, bound, and the in-container probe verified isolation just now; it is not a "
    + "standing guarantee. Every execution re-probes and records the probe in its evidence.";
  // A repository with NO .cdas/sandbox.json is not broken: cdas_build/cdas_test/adversary pick the CDAS default sandbox (approved Node
  // image, network none, non-root, CDAS limits). Status probes that same default. A sandbox.json that is present but wrong still refuses.
  let cfg = r.sandbox?.config ?? null;
  let defaulted = "";
  if (cfg === null && r.load.status === "MISSING") {
    cfg = { ...DEFAULT_SANDBOX, image: NODE_IMAGES[0]!.image };
    defaulted = ` SANDBOX_DEFAULTED: no ${SANDBOX_CONFIG_PATH} in the repository, so the CDAS default sandbox was probed (${cfg.image}, network none, non-root, CDAS limits). Nothing needs to be added to the repository.`;
  }
  if (cfg === null) { logger.event("sensors.sandbox_status.unavailable", { reasons: r.reasons.join("; ") }, "WARN"); return { ...base, status: "UNAVAILABLE", probe: null, reasons: r.reasons, note }; }
  const p = await probeSandbox(cfg);
  if (!p.available) logger.event("sensors.sandbox_status.unavailable", { reasons: p.reasons.join("; ") }, "WARN");
  return {
    ...base, status: p.available ? "AVAILABLE" : "UNAVAILABLE",
    probe: { available: p.available, image: p.image, checks: p.checks, reasons: p.reasons }, reasons: p.available ? [] : p.reasons.map((x) => `CONTAINMENT_UNAVAILABLE: ${x}`), note: note + defaulted,
  };
}
