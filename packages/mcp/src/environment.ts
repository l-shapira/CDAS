import { existsSync } from "node:fs";
import { isAbsolute } from "node:path";
import { digest } from "@cdas/dede";
import { canonicalJson } from "@cdas/core";
import { captureInventoryBinding, createReader, REPO_INTEL_TOOL, DEFAULT_INVENTORY_SCOPE, InventoryError } from "@cdas/repo-intel";
import { bindingHash, GitSafetyError } from "@cdas/store";
import { buildReviewerTestDirections, planTestHarness, type EnvironmentAction } from "./environment-execution.js";
import { cdasPolicy } from "./inventory.js";
import { runLogLogger } from "./run-log.js";
import { documentFor, hostPlanningInputs } from "./dede.js";
import { logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";
import { resolveReviewEnvironment, reviewPlanningInputs, bindHostCommands, compileReviewCommands } from "./environment-resolution.js";

export interface EnvironmentPlanArgs { root: string; deny?: string[] | undefined; toolchainSelections?: Readonly<Record<string, string>>; action?: EnvironmentAction | undefined; cmake_preset?: string | undefined }

/** Stage 0: shared, read-only intake for the rest of a review. It does not build, fetch or execute project code. */
export function stage0PreflightTool(args: EnvironmentPlanArgs): { ok: true; text: string } | { ok: false; text: string } {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  try {
    const doc = requireStage0Dede(args.root);
    logStage0DedeConsumption(doc, "stage0-preflight", "validated discovery export returned to caller");
    return { ok: true, text: canonicalJson(doc) };
  } catch (e) {
    if (e instanceof GitSafetyError || e instanceof InventoryError || e instanceof Error) {
      runLogLogger.event("mcp.stage0_preflight.failed", { phase: "stage0_handler", error: e.message }, "ERROR");
      return { ok: false, text: e.message };
    }
    throw e;
  }
}

/** Read-only Stage 15a plan from the validated DEDE discovery export. */
export function environmentPlanTool(args: EnvironmentPlanArgs): { ok: true; text: string } | { ok: false; text: string } {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  let stage0;
  try { stage0 = requireStage0Dede(args.root); }
  catch (e) { return { ok: false, text: `STAGE0_DEDE_EXPORT_UNAVAILABLE: ${e instanceof Error ? e.message : String(e)}` }; }
  logStage0DedeConsumption(stage0, "environment-plan", "project ownership, environment declarations and command planning");
  try {
    const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...(args.deny ?? [])], tools: [REPO_INTEL_TOOL] };
    const binding = captureInventoryBinding(args.root, { scope, policy: cdasPolicy() });
    const bindingDigest = bindingHash(binding);
    if (stage0.dede!.inventory.binding !== bindingDigest) return { ok: false, text: "STALE_STAGE0_EXPORT: environment planning source binding differs from the Stage 0 DEDE export" };
    const reader = createReader(args.root, binding);
    const shared = resolveReviewEnvironment(reader, {}, args.toolchainSelections, bindingDigest);
    const { discovery, resolution, allPaths, read: readWithD6 } = shared;
    const followUpDirections = buildReviewerTestDirections(resolution);
    const action = args.action ?? "test";
    const commandPlan = compileReviewCommands(resolution, action, allPaths, readWithD6, shared.npmEvidence, args.cmake_preset);
    const inputs = reviewPlanningInputs(hostPlanningInputs(args.toolchainSelections), stage0.dede!, {
      overlays: {}, selections: args.toolchainSelections ?? {}, exclusions: shared.exclusions,
    });
    const specification = documentFor(stage0.dede!, bindHostCommands(stage0.dede!, inputs, commandPlan.commands, action));
    const planIdentity = digest({ binding: bindingDigest, discovery: stage0.dede_environment_export!.digest,
      findings_path: stage0.findings_path ?? ".", action, cmake_preset: args.cmake_preset ?? null, plan: specification.plan.environmentId });
    const testHarness = action === "test" ? planTestHarness(resolution, allPaths, undefined, readWithD6) : undefined;
    return {
      ok: true,
      text: canonicalJson({
        discovery,
        resolution,
        action,
        excluded_units: shared.exclusions,
        configuration_blockers: commandPlan.configuration_blockers ?? [],
        discovery_evidence: stage0DiscoverySummary(stage0),
        plan_identity: planIdentity,
        environment_specification: specification,
        binding: { schema: binding.schema, hash: bindingDigest, files: binding.files.length },
        ...(followUpDirections.length > 0 ? { follow_up_directions: followUpDirections } : {}),
        ...(testHarness ? { test_harness: testHarness } : {}),
      }),
    };
  } catch (e) {
    if (e instanceof GitSafetyError || e instanceof InventoryError || e instanceof Error) {
      runLogLogger.event("mcp.environment_plan.failed", { error: e.message }, "WARN");
      return { ok: false, text: e.message };
    }
    throw e;
  }
}
