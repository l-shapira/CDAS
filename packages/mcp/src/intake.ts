import { existsSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { canonicalJson, LimitExceededError, systemClock, logSwallowed } from "@cdas/core";
import { GitSafetyError, IntakeError, IntakeStore } from "@cdas/store";
import { memoryLocation } from "./context.js";
import { runLogLogger } from "./run-log.js";
import { scratchLocation } from "./sandbox.js";

/**
 * Stage 9d intake tools (D10-D13): `cdas_record_inception_snapshot`, `cdas_submission_report`, `cdas_acknowledge_submission`, and the
 * admission every sandbox-executing tool runs before anything else (user answer A1: a required `submission_id`). The intake store
 * lives in the CDAS-owned memory location (`<memory_dir>/intake`), never inside a reviewed tree. None of these tools makes, records
 * or implies a gate decision: the acknowledgment is an UNSIGNED intake record, not proof of human presence; final gates stay blocked
 * until Stage 14 signed receipts.
 */

type Reply = { ok: true; text: string } | { ok: false; text: string };
export interface IntakeLocation { memoryDir?: string | null | undefined; scratchDir?: string | null | undefined }

export function intakeStore(loc: IntakeLocation): IntakeStore {
  return new IntakeStore(join(memoryLocation(loc.memoryDir ?? undefined).dir, "intake"), systemClock);
}
const cdasOwned = (loc: IntakeLocation): string[] => [scratchLocation(loc.scratchDir)];

function rootCheck(root: string, name = "root"): Reply | null {
  if (!isAbsolute(root)) return { ok: false, text: `INVALID_ARGUMENT: ${name} must be an absolute path, got '${root}'` };
  if (!existsSync(root)) return { ok: false, text: `INVALID_ARGUMENT: ${name} '${root}' does not exist` };
  return null;
}

function guard(e: unknown): Reply {
  if (e instanceof IntakeError || e instanceof GitSafetyError || e instanceof LimitExceededError) {
    runLogLogger.event("mcp.intake.refused", { error: e.message }, "WARN");
    return { ok: false, text: e.message };
  }
  throw e;
}

export interface SnapshotArgs { root: string; source_rev?: string | undefined; source_dir?: string | undefined }

export function recordInceptionSnapshotTool(args: SnapshotArgs, _loc: IntakeLocation): Reply {
  const bad = rootCheck(args.root);
  if (bad) return bad;
  return { ok: true, text: canonicalJson({
    schema: "cdas.inception_snapshot_retired.v1", status: "NOT_APPLICABLE", source: "SUPPLIED_WORKING_TREE",
  }) };
}

export interface SubmissionArgs { root: string; snapshot_id?: string | undefined }

export function submissionReportTool(args: SubmissionArgs, loc: IntakeLocation): Reply {
  const bad = rootCheck(args.root);
  if (bad) return bad;
  try {
    const r = intakeStore(loc).submit({ root: args.root, cdasOwned: cdasOwned(loc) });
    return {
      ok: true,
      text: canonicalJson({
        schema: "cdas.submission_report_result.v1", submission_id: r.submission.submission_id, report_digest: r.report_digest,
        frozen_digest: r.submission.tree.frozen_digest, report: r.report,
        intake_status: "RECORDED",
        next: "Review the report. If it is correct, call cdas_acknowledge_submission with this submission_id and report_digest; every sandbox tool then needs the "
          + "submission_id. Any later change to the tree invalidates the submission and requires a new one.",
      }),
    };
  } catch (e) { logSwallowed("intake.submission_report_tool_failed", e);
    return guard(e);
  }
}

export interface AckArgs { submission_id: string; report_digest: string }

export function acknowledgeSubmissionTool(args: AckArgs, loc: IntakeLocation): Reply {
  try {
    return { ok: true, text: canonicalJson(intakeStore(loc).acknowledge(args.submission_id, args.report_digest)) };
  } catch (e) { logSwallowed("intake.acknowledge_submission_tool_failed", e);
    return guard(e);
  }
}

/** Admission for a sandbox-executing tool; null when admitted, otherwise the refusal (audited in the intake store). */
export function admitSubmission(root: string, submissionId: string | undefined, loc: IntakeLocation): Reply | null {
  if (submissionId === undefined) return { ok: false, text: "SUBMISSION_REQUIRED: this tool executes repository code; call cdas_submission_report, review it, acknowledge it, then pass submission_id" };
  try {
    intakeStore(loc).admitDispatch(submissionId, root);
    return null;
  } catch (e) { logSwallowed("intake.admit_submission_failed", e);
    return guard(e);
  }
}
