import { existsSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { canonicalJson, LimitExceededError, systemClock } from "@cdas/core";
import {
  DiffArgumentError, InventoryError, MemoryStoreError, PolicyError, RevisionPairRequiresGitError, runContext,
  type DiffRequest, type SensorApplicabilityInput,
} from "@cdas/repo-intel";
import { boundHeadReader, builtinRegistry, evaluateApplicability, evaluateInProcessApplicability } from "@cdas/sensors";
import { GitSafetyError } from "@cdas/store";
import { cdasPolicy } from "./inventory.js";
import { runLogLogger } from "./run-log.js";
import { userDataRoot } from "./runtime-paths.js";
import { findingsScope, logStage0DedeConsumption, matchesFindingsFiles, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";

/**
 * `cdas_get_context` (Stage 4b): the deterministic, diff-first Review Context Envelope and repository context model.
 * Read-only with respect to the reviewed repository: no repository code runs and nothing is written there. With
 * `remember: true` CDAS derives memory items from its own deterministic facts into the CDAS-owned store (never from
 * caller-supplied text). The result is context, not a verdict: it authorizes no gate and waives nothing.
 */

export const GET_CONTEXT_RESULT_SCHEMA = "cdas.get_context_result.v1";
/**
 * Memory store location. `configuredMemoryDir` comes from the CDAS config file (config.ts). Without it, use the per-user
 * application data root, independent of the launch directory. Either location must lie outside the
 * reviewed repository: the physical-path isolation check runs on every call and refuses explicitly otherwise.
 */
export function memoryLocation(configuredMemoryDir: string | undefined): { dir: string; source: "config" | "user-default" } {
  return configuredMemoryDir !== undefined ? { dir: configuredMemoryDir, source: "config" } : { dir: join(userDataRoot(), "memory"), source: "user-default" };
}

export interface ContextArgs {
  root: string;
  mode?: "working_tree" | "revision_pair" | undefined;
  base?: string | undefined;
  head?: string | undefined;
  deny?: string[] | undefined;
  remember?: boolean | undefined;
  /** Digest from an earlier call: the result states whether the context is unchanged. */
  previous_digest?: string | undefined;
}

export function contextTool(args: ContextArgs, configuredMemoryDir?: string): { ok: true; text: string } | { ok: false; text: string } {
  const memory = memoryLocation(configuredMemoryDir);
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  let stage0;
  try { stage0 = requireStage0Dede(args.root); }
  catch (e) { return { ok: false, text: `STAGE0_DEDE_EXPORT_UNAVAILABLE: ${e instanceof Error ? e.message : String(e)}` }; }
  logStage0DedeConsumption(stage0, "review-context", "project ownership and declared environment context");
  const mode = args.mode ?? "working_tree";
  let diff: DiffRequest;
  if (mode === "revision_pair") {
    if (!args.base || !args.head) return { ok: false, text: "INVALID_ARGUMENT: revision_pair mode requires both base and head" };
    diff = { mode, base: args.base, head: args.head };
  } else {
    if (args.head) return { ok: false, text: "INVALID_ARGUMENT: working_tree mode compares against the working tree; 'head' is not accepted" };
    diff = { mode, ...(args.base ? { base: args.base } : {}) };
  }
  try {
    const registry = builtinRegistry();
    const readHead = boundHeadReader(args.root);
    const sensors = (binding: Parameters<typeof evaluateApplicability>[1]): SensorApplicabilityInput[] => registry.ids().map((id) => {
      if (registry.kind(id) === "IN_PROCESS") {
        const a = evaluateInProcessApplicability(registry, id, binding, "SOURCE_ONLY", readHead);
        return {
          sensor_id: id, manifest_hash: registry.manifestHash(id), status: a.kind,
          reasons: a.kind === "APPLICABLE" ? ["in-process CDAS analyzer (no repository code runs)"] : a.reasons, targets: a.kind === "APPLICABLE" ? a.targets.length : 0,
        };
      }
      const m = registry.manifest(id);
      const a = evaluateApplicability(m, binding, "SOURCE_ONLY");
      return {
        sensor_id: id, manifest_hash: registry.manifestHash(id), status: a.kind,
        reasons: a.kind === "APPLICABLE" ? [`config ${a.config}`] : a.reasons, targets: a.kind === "APPLICABLE" ? a.targets.length : 0,
      };
    });
    const scope = findingsScope(stage0, args.deny);
    const r = runContext(args.root, {
      diff, scope, policy: cdasPolicy(), sensors, sensors_hash: registry.hash(),
      memory_dir: memory.dir, remember: args.remember === true, now: systemClock.nowIso(),
    });
    if (!matchesFindingsFiles(stage0, r.binding)) return { ok: false, text: "STALE_STAGE0_EXPORT: review context source changed after DEDE discovery" };
    const previous = args.previous_digest === undefined ? null : { digest: args.previous_digest, status: args.previous_digest === r.envelope.digest ? "UNCHANGED" : "CHANGED" };
    return {
      ok: true,
      text: canonicalJson({
        schema: GET_CONTEXT_RESULT_SCHEMA, digest: r.envelope.digest, envelope: r.envelope, repo_context: r.model, memory_store: memory,
        environment_context: stage0DiscoverySummary(stage0),
        runtime_context: { status: "UNAVAILABLE", reason: "This operation used the bound working tree and declared project facts" },
        freshness: { ...r.envelope.freshness, previous },
      }),
    };
  } catch (e) {
    if (e instanceof GitSafetyError || e instanceof InventoryError || e instanceof LimitExceededError || e instanceof PolicyError
      || e instanceof DiffArgumentError || e instanceof RevisionPairRequiresGitError) {
      runLogLogger.event("mcp.context.refused", { error: e.message }, "WARN");
      return { ok: false, text: e.message };
    }
    if (e instanceof MemoryStoreError) {
      runLogLogger.event("mcp.context.memory_store_error", { error: e.message }, "WARN");
      return { ok: false, text: `${e.message} [memory store '${memory.dir}' from ${memory.source}; set memory_dir in the CDAS config file (--config <file> or CDAS_CONFIG) to an absolute directory outside the reviewed repository]` };
    }
    throw e;
  }
}
