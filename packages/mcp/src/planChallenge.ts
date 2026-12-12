import { existsSync } from "node:fs";
import { isAbsolute } from "node:path";
import { canonicalJson, LimitExceededError } from "@cdas/core";
import { DEFAULT_INVENTORY_SCOPE, InventoryError, PolicyError, REPO_INTEL_TOOL } from "@cdas/repo-intel";
import { runPlanChallenge } from "@cdas/requirements";
import { GitSafetyError } from "@cdas/store";
import { cdasPolicy } from "./inventory.js";
import { currentStage0, logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";
import { runLogLogger } from "./run-log.js";

/**
 * `cdas_challenge_plan` (Stage 7): read-only plan challenge over the structured `.cdas/requirements.json` and
 * `.cdas/plan.json` (or one explicit, bound, in-scope plan path). It reads the repository through the binding-verified
 * reader, executes nothing, authorizes no gate and never turns prose into a requirement or a plan.
 */

export interface PlanChallengeArgs {
  root: string;
  deny?: string[] | undefined;
  plan_path?: string | undefined;
}

export function planChallengeTool(args: PlanChallengeArgs): { ok: true; text: string } | { ok: false; text: string } {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  try {
    const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...(args.deny ?? [])], tools: [REPO_INTEL_TOOL] };
    const result = runPlanChallenge(args.root, { scope, policy: cdasPolicy(), planPath: args.plan_path ?? null });
    const context = currentStage0();
    if (!context) return { ok: true, text: canonicalJson(result) };
    const bound = requireStage0Dede(args.root);
    logStage0DedeConsumption(bound, "challenge-plan", "defensive project plan and unresolved DEDE requirements");
    const sourcePlan = {
      status: "READY",
      findings_path: bound.findings_path ?? ".",
      export_digest: bound.dede_export!.digest,
      checks: ["Verify source-to-project associations", "Review supported language coverage", "Review unresolved dependency and configuration evidence"],
      outstanding: bound.dede!.requirements.filter(requirement => requirement.disposition !== "resolved" && requirement.disposition !== "waived")
        .slice(0, 30).map(requirement => ({ id: requirement.id, disposition: requirement.disposition })),
    };
    return { ok: true, text: canonicalJson({ ...result, discovery_evidence: stage0DiscoverySummary(bound),
      defensive_source_plan: sourcePlan, runtime_prerequisites: { status: "NOT_PERFORMED", evidence: "An authorized, compatible DEDE run manifest is required for runtime conclusions" } }) };
  } catch (e) {
    // Explicit, typed refusals; never a partial result.
    if (e instanceof GitSafetyError || e instanceof InventoryError || e instanceof LimitExceededError || e instanceof PolicyError) {
      runLogLogger.event("mcp.plan_challenge.refused", { error: e.message }, "WARN");
      return { ok: false, text: e.message };
    }
    throw e;
  }
}
