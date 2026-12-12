import { createHash } from "node:crypto";
import { existsSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import { logEvent } from "./run-log.js";
import { GATE_TOOLS, runGateSelfCheck } from "./gate-selfcheck.js";
import { classifyResult, type SweepRecord } from "./report-builder.js";
import { logSwallowed, systemClockNowMs } from "@cdas/core";
import { currentStage0 } from "./stage0.js";

/**
 * "Every test CDAS is capable of": after cdas_test, run every other tool that only needs the project folder (plus an acknowledged
 * submission for the tools that execute repository code). A tool that cannot run is listed with the plain reason, never skipped silently.
 */

export interface SweepRegistration { name: string; schema: Record<string, unknown> | undefined; call: (args: Record<string, unknown>) => Promise<unknown> }
export type SweepEntry = Omit<SweepRecord, "status"> & { status: Exclude<SweepRecord["status"], "RAN"> };

const PARENT_TOOLS = new Set(["cdas_test", "cdas_build", "cdas_submission_report", "cdas_acknowledge_submission"]);

const EXPLICIT_INPUTS: Record<string, string> = {
  cdas_validate_finding: "requires a recorded finding, applicable target, hypothesis and explicit authorization",
  cdas_run_poc: "requires a genuine case and explicit authorization",
  cdas_chain_findings: "requires evidence of a finding relationship, applicable scope and explicit authorization",
  cdas_replay_request: "requires an explicitly selected stored case",
  cdas_toolchain: "requires an explicitly selected toolchain operation",
};

const textOf = (r: unknown): string => (r as { content?: Array<{ type?: string; text?: string }> } | null)?.content?.find((c) => c.type === "text")?.text ?? "";
const failed = (r: unknown): boolean => (r as { isError?: boolean } | null)?.isError === true;
const headline = (t: string): string => {
  try { const j = JSON.parse(t) as Record<string, unknown>; const s = j.status ?? j.verdict ?? j.result ?? j.outcome; if (typeof s === "string") return s.slice(0, 120); } catch (e) { logSwallowed("test_sweep.headline_failed", e, {}, "INFO"); /* plain text */ }
  return t.replace(/\s+/g, " ").slice(0, 120);
};

/** The required input names of a tool (zod shape entries that are not optional). */
function requiredFields(schema: Record<string, unknown> | undefined): string[] {
  if (!schema) return [];
  return Object.entries(schema).filter(([, v]) => { try { return !(v as { isOptional(): boolean }).isOptional(); } catch (e) { logSwallowed("test_sweep.required_fields_failed", e); return true; } }).map(([k]) => k);
}

/** Judges a tool's own answer: completed, completed with findings, incomplete or errored (see classifyResult). */
function judge(tool: string, r: unknown): { status: SweepEntry["status"]; reason?: string } {
  const t = textOf(r);
  let parsed: unknown = null;
  try { parsed = JSON.parse(t); } catch (e) { logSwallowed("test_sweep.judge_failed", e, {}, "INFO"); /* plain text */ }
  return classifyResult(tool, parsed, failed(r));
}

export function sweepResultRecord(tool: string, result: unknown, invoked = true, causedBy?: string): SweepEntry {
  const text = textOf(result);
  const decision = judge(tool, result);
  const protocolStatus = headline(text);
  let executionIdentity: SweepEntry["executionIdentity"];
  if (tool === "cdas_test" || tool === "cdas_build" || tool === "cdas_environment_plan") {
    try {
      const value = JSON.parse(text);
      executionIdentity = { recipe: value?.recipe_hash ?? null,
        plan: value?.environment_specification?.plan?.environmentId ?? null,
        manifest: value?.run_manifest?.digest ?? value?.parent_run_manifest_digest ?? null, image: value?.image_digest ?? null };
    } catch { /* Older or unstructured answers carry no execution identity. */ }
  }
  const blocked = ["BLOCKED", "AWAITING_APPROVAL", "NEEDS_SPECIFICATION", "BUILT_UNAPPROVED", "RESOURCE_LIMIT"].includes(protocolStatus);
  return { tool, ...decision, invoked, returned: invoked, headline: protocolStatus,
    ...(blocked ? { disposition: "BLOCKED" as const } : {}),
    ...(executionIdentity ? { executionIdentity } : {}),
    evidenceSha256: text ? createHash("sha256").update(text).digest("hex") : null,
    ...(causedBy ? { causedBy } : {}) };
}

/** Tools whose own input has no project folder: the sweep records their answer under the folder it is reviewing. */
const NO_ROOT_TOOLS = new Set(["cdas_get_status", "cdas_view_reports", "cdas_acknowledge_submission", "cdas_toolchain"]);

export async function runTestSweep(opts: { root: string; deny?: string[] | undefined; authorized: boolean; offline?: boolean; signal?: AbortSignal; toolchain?: Record<string, unknown>; tools: SweepRegistration[]; dedeEnvironmentExport?: import("./gate-selfcheck.js").GateSelfCheckEnvironmentExport; record?: ((tool: string, args: unknown, result: unknown, ms: number) => void) | undefined; onToolStart?: ((tool: string) => void) | undefined }): Promise<SweepEntry[]> {
  const { root, deny, authorized, tools } = opts;
  const stage0 = currentStage0();
  let gateEnvironmentExport = opts.dedeEnvironmentExport;
  if (gateEnvironmentExport && stage0) {
    const expected = stage0.dede_environment_export;
    if (!expected || gateEnvironmentExport.digest !== expected.digest || gateEnvironmentExport.source_digest !== expected.source_digest || gateEnvironmentExport.binding !== expected.binding) {
      logEvent("dede.sweep.export_rejected", { review_id: stage0.review_id, digest: gateEnvironmentExport.digest, expected_digest: expected?.digest ?? null, source_binding_digest: stage0.source_binding_digest }, "WARN");
      gateEnvironmentExport = undefined;
    } else {
      logEvent("dede.consumer.used", { consumer: "stage14-sweep-self-check", review_id: stage0.review_id, artifact: stage0.dede_export?.path, digest: stage0.dede_export?.digest, environment_artifact: expected.path, environment_digest: expected.digest, source_binding_digest: stage0.source_binding_digest, validation: "VERIFIED", evidence: "gate applicability and source declarations" }, "DEBUG");
    }
  }
  const record = (tool: string, args: unknown, result: unknown, ms: number): void => {
    if (!opts.record) return;
    try { opts.record(tool, args, result, ms); } catch (e) { logEvent("sweep.record_failed", { tool, error: e instanceof Error ? e.message : String(e) }, "WARN"); }
  };
  const out: SweepEntry[] = [];
  const recordNotRun = (tool: string, reason: string): void => {
    logEvent("sweep.tool.not_run", { tool, reason });
    out.push({ tool, status: "NOT_RUN", reason, invoked: false, returned: false });
  };
  if (!isAbsolute(root) || !existsSync(root) || !statSync(root).isDirectory()) {
    const why = "the project folder is not an existing absolute folder, so no other CDAS test was run";
    logEvent("sweep.skipped", { root, why }, "WARN");
    return tools.filter(tool => !PARENT_TOOLS.has(tool.name)).map(tool => ({ tool: tool.name, status: "NOT_RUN", reason: why, invoked: false, returned: false }));
  }
  const by = new Map(tools.map((t) => [t.name, t]));
  const base: Record<string, unknown> = { root, ...(deny ? { deny } : {}) };
  const intakeScopeReason = deny?.length
    ? "Whole-tree intake requires access beyond this review's explicit exclusions"
    : undefined;
  const sweepStarted = systemClockNowMs();
  logEvent("sweep.phase.start", { tools: tools.length, root, serial: true, caller_deadline: "not provided by MCP request", authorization_present: authorized, deny_glob_count: deny?.length ?? 0 });
  tools.forEach((t, i) => logEvent("sweep.tool.registered", { tool: t.name, index: i + 1, total: tools.length, schema_available: !!t.schema, required_fields: requiredFields(t.schema) }));

  const compatibilityTool = by.get("cdas_record_inception_snapshot");
  if (compatibilityTool) out.push({ tool: compatibilityTool.name, status: "COMPLETED", headline: "NOT_APPLICABLE", reason: "The caller-supplied working tree is the source of truth", invoked: false, returned: false });

  // Open and (with the user's authorization) acknowledge the submission the executing tools require.
  const submissionEntries = new Map<string, SweepEntry>();
  let submissionCause = "cdas_submission_report";
  let submissionId: string | undefined;
  let submissionNote = intakeScopeReason ?? "";
  const rep = by.get("cdas_submission_report");
  const ack = by.get("cdas_acknowledge_submission");
  const openAndAcknowledgeSubmission = async (): Promise<string | undefined> => {
    if (!rep || !ack) { submissionNote = "the submission tools are not available"; return undefined; }
    const reportStarted = systemClockNowMs();
    logEvent("sweep.submission_report.start", { tool: rep.name, root });
    let invoked = rep.name;
    submissionCause = rep.name;
    try {
      const r = await rep.call({ root });
      submissionEntries.set(rep.name, sweepResultRecord(rep.name, r));
      const j = JSON.parse(textOf(r)) as { submission_id?: string; report_digest?: string };
      logEvent("sweep.submission_report.end", { elapsed_ms: systemClockNowMs() - reportStarted, is_error: failed(r), submission_id_present: !!j.submission_id, report_digest_present: !!j.report_digest, result_bytes: textOf(r).length }, failed(r) ? "WARN" : "INFO");
      if (failed(r) || !j.submission_id || !j.report_digest) { submissionNote = "the submission report did not return a submission id"; return undefined; }
      submissionCause = ack.name;
      if (!authorized) { submissionNote = "the submission was not acknowledged: pass authorize: true (or set run_approval to all_local_reviews) to let tools that execute repository code run"; return undefined; }
      const t1 = systemClockNowMs();
      logEvent("sweep.submission_acknowledgement.start", { tool: ack.name, submission_id_present: true, report_digest_present: true });
      invoked = ack.name;
      const a = await ack.call({ submission_id: j.submission_id, report_digest: j.report_digest });
      logEvent("sweep.submission_acknowledgement.end", { elapsed_ms: systemClockNowMs() - t1, is_error: failed(a), result_bytes: textOf(a).length, headline: headline(textOf(a)) }, failed(a) ? "WARN" : "INFO");
      record("cdas_acknowledge_submission", { submission_id: j.submission_id }, a, systemClockNowMs() - t1);
      submissionEntries.set(ack.name, sweepResultRecord(ack.name, a, true, rep.name));
      if (failed(a)) { submissionNote = `the submission acknowledgement was refused: ${headline(textOf(a))}`; return undefined; }
      return j.submission_id;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      logEvent("sweep.submission_setup.error", { phase: "submission report or acknowledgement", elapsed_ms: systemClockNowMs() - reportStarted, error: message }, "ERROR");
      logSwallowed("test_sweep.record_failed_2", e);
      if (!submissionEntries.has(invoked)) submissionEntries.set(invoked, { tool: invoked, status: "ERROR", reason: message, invoked: true, returned: false });
      submissionNote = `the submission could not be opened: ${message}`;
      return undefined;
    }
  };
  if (!opts.signal?.aborted && !intakeScopeReason) submissionId = await openAndAcknowledgeSubmission();
  logEvent("sweep.submission", { acknowledged: submissionId !== undefined, note: submissionNote || undefined }, submissionId ? "INFO" : "WARN");

  let gateDone = false;
  for (let toolIndex = 0; toolIndex < tools.length; toolIndex++) {
    const t = tools[toolIndex]!;
    logEvent("sweep.tool.evaluate", { tool: t.name, index: toolIndex + 1, total: tools.length, schema_available: !!t.schema, required_fields: requiredFields(t.schema), history_tool: t.name === "cdas_record_inception_snapshot", performed_by_parent: PARENT_TOOLS.has(t.name), gate_selfcheck_member: (GATE_TOOLS as readonly string[]).includes(t.name) });
    if (opts.signal?.aborted && !PARENT_TOOLS.has(t.name) && t.name !== "cdas_record_inception_snapshot") {
      if (!out.some(entry => entry.tool === t.name)) recordNotRun(t.name, "The caller cancelled the run before this tool started");
      continue;
    }
    if ((GATE_TOOLS as readonly string[]).includes(t.name)) {
      // The five human-gate tools run as one real, linked sequence (throwaway keys, REFUSED only), not as five calls with invented ids.
      if (!gateDone) {
        gateDone = true;
        const gateStarted = systemClockNowMs();
        try {
          const entries = await runGateSelfCheck(tools, process.env, gateEnvironmentExport);
          out.push(...entries);
          logEvent("sweep.gate_selfcheck.end", { elapsed_ms: systemClockNowMs() - gateStarted, entries: entries.length });
        } catch (error) {
          const reason = error instanceof Error ? error.message : String(error);
          const eventId = "stage14-self-check";
          logEvent("sweep.gate_selfcheck.error", { elapsed_ms: systemClockNowMs() - gateStarted, reason }, "ERROR");
          for (const tool of GATE_TOOLS.filter(name => by.has(name))) out.push({ tool, status: "ERROR", reason, selfCheck: true, eventId, causedBy: eventId });
        }
      }
      continue;
    }
    if (t.name === "cdas_record_inception_snapshot") { logEvent("sweep.tool.decision", { tool: t.name, decision: "retired_compatibility_endpoint" }); continue; }
    if (PARENT_TOOLS.has(t.name)) continue;
    const need = requiredFields(t.schema);
    const args: Record<string, unknown> = { ...base };
    const explicitInput = EXPLICIT_INPUTS[t.name];
    const toolchainInput = t.name === "cdas_toolchain" ? opts.toolchain : undefined;
    if (explicitInput && !toolchainInput) { recordNotRun(t.name, explicitInput); continue; }
    const noRoot = NO_ROOT_TOOLS.has(t.name);
    if (noRoot) for (const key of Object.keys(args)) delete args[key];
    if (toolchainInput) Object.assign(args, toolchainInput);
    if (t.name === "cdas_supply_chain_review" && opts.offline) args.offline = true;
    if (need.includes("submission_id")) {
      if (!submissionId) { out.push({ tool: t.name, status: "NOT_RUN", reason: submissionNote || "needs an acknowledged submission", invoked: false, returned: false, causedBy: submissionCause }); continue; }
      args.submission_id = submissionId;
    }
    const missing = need.filter((k) => !(k in args));
    if (missing.length) { recordNotRun(t.name, `needs ${missing.join(", ")}, which only a person or an earlier finding can supply`); continue; }
    if (!noRoot && t.schema && !("root" in t.schema)) { recordNotRun(t.name, "takes no project folder"); continue; }
    try {
      const t1 = systemClockNowMs();
      const index = tools.findIndex((candidate) => candidate.name === t.name) + 1;
      opts.onToolStart?.(t.name);
      logEvent("sweep.tool.start", { tool: t.name, index, total: tools.length, elapsed_ms: systemClockNowMs() - sweepStarted, awaited_call: true, required_fields: need, supplied_fields: Object.keys(args).sort(), submission_id_present: "submission_id" in args });
      let r = await t.call(args);
      if (need.includes("submission_id") && authorized && failed(r) && /^UNKNOWN_SUBMISSION:/.test(textOf(r))) {
        logEvent("sweep.submission_reset_recovered", { tool: t.name, previous_submission_id: submissionId, warning: "Intake store lost submission mid-sweep (storage directory was reset); re-opening and re-acknowledging submission." }, "WARN");
        const recoveredId = await openAndAcknowledgeSubmission();
        if (recoveredId) {
          submissionId = recoveredId;
          args.submission_id = recoveredId;
          r = await t.call(args);
        }
      }
      logEvent("sweep.tool.end", { tool: t.name, ms: systemClockNowMs() - t1, elapsed_ms: systemClockNowMs() - sweepStarted, is_error: failed(r), result_bytes: textOf(r).length }, failed(r) ? "WARN" : "INFO");
      if (NO_ROOT_TOOLS.has(t.name)) record(t.name, args, r, systemClockNowMs() - t1);
      const j = judge(t.name, r);
      out.push(sweepResultRecord(t.name, r));
      logEvent("sweep.tool.judged", { tool: t.name, status: j.status, reason: j.reason, headline: headline(textOf(r)) }, j.status === "ERROR" ? "ERROR" : j.status === "INCOMPLETE" ? "WARN" : "INFO");
    } catch (e) { const message = e instanceof Error ? e.message : String(e); logEvent("sweep.tool.error", { tool: t.name, ms: systemClockNowMs() - sweepStarted, error: message }, "ERROR"); logSwallowed("test_sweep.cases_failed", e); out.push({ tool: t.name, status: "ERROR", reason: message, invoked: true, returned: false }); }
  }
  logEvent("sweep.done", { elapsed_ms: systemClockNowMs() - sweepStarted, completed: out.filter((e) => e.status === "COMPLETED").length, with_findings: out.filter((e) => e.status === "COMPLETED_WITH_FINDINGS").length, incomplete: out.filter((e) => e.status === "INCOMPLETE").length, error: out.filter((e) => e.status === "ERROR").length, not_run: out.filter((e) => e.status === "NOT_RUN").length });
  for (const tool of ["cdas_submission_report", "cdas_acknowledge_submission"]) {
    if (!by.has(tool)) continue;
    out.push(submissionEntries.get(tool) ?? { tool, status: "NOT_RUN", reason: submissionNote, invoked: false, returned: false, ...(tool === "cdas_acknowledge_submission" && submissionCause === "cdas_submission_report" ? { causedBy: submissionCause } : {}) });
  }
  for (const row of out) logEvent("sweep.tool.disposition", {
    tool: row.tool, outcome: row.status, disposition: row.disposition,
    invoked: row.invoked ?? false, returned: row.returned ?? false, caused_by: row.causedBy, evidence_digest: row.evidenceSha256,
  });
  return out;
}
