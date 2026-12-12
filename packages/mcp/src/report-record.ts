import { createHash, randomUUID } from "node:crypto";
import { readdirSync, statSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { buildId } from "./build-id.js";
import { activeRun, runDirFor } from "./run-state.js";
import type { LoadedConfig } from "./config.js";
import { currentDedeReview } from "./dede.js";
import { logEvent, reviewLogSnapshot } from "./run-log.js";
import { buildReportParts, classifyResult, firstIdentityMismatch, recordedStageIdentity, reportName, type StoredResult, type SweepRecord } from "./report-builder.js";
import { writeReport, writeReportArtifactSidecar, writeReportSidecar } from "./reports.js";
import { logSwallowed, parseEvidenceOutcome, readJsonBounded, systemClock } from "@cdas/core";
import { currentStage0, stage0DiscoverySummary } from "./stage0.js";
import { recordRunOutcome, recordRunReport, runRecord, type ScopeCompletionStatus, type ScopeProvenance } from "./run-state.js";

/**
 * After every completed tool request that names a project folder, keep that tool's latest result and rewrite the
 * project's report from every result stored so far. CDAS reports wherever it stops. This never changes a tool's result
 * and never hides report-write problems: they are logged, persisted on the run record when possible, and returned to the caller.
 */

const TOOL_RESULT_FILE = /^cdas_[a-z0-9_]+\.json$/;

/** A tool answer bigger than this is kept whole in a companion file; the stored record holds a small pointer so it is never over the 16 MiB read limit. */
export const MAX_STORED_TEXT_BYTES = 8 * 1024 * 1024;

/** Returns the text to store. Over the limit: the full text goes to <tool>.full.txt (not matched as a result file) and a small JSON pointer is returned. Nothing is cut or lost. */
export function offloadLargeText(dir: string, tool: string, text: string): string {
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes <= MAX_STORED_TEXT_BYTES) return text;
  const companion = join(dir, `${tool}.full.txt`);
  try {
    writeFileSync(companion, text, "utf8");
  } catch (e) {
    logEvent("report.payload_offload_failed", { tool, bytes, error: e instanceof Error ? e.message : String(e) }, "ERROR");
    return JSON.stringify({ status: "TOO_LARGE_NOT_STORED", bytes, limit_bytes: MAX_STORED_TEXT_BYTES, reason: "the full answer could not be written to a companion file" });
  }
  logEvent("report.payload_offloaded", { tool, bytes, companion }, "WARN");
  return JSON.stringify({ status: "OFFLOADED_TO_COMPANION", message: `The ${tool} answer was ${(bytes / 1048576).toFixed(1)} MiB, over the ${MAX_STORED_TEXT_BYTES / 1048576} MiB stored-result limit, so the full answer is in the companion file.`, companion_file: companion, bytes, sha256: createHash("sha256").update(text, "utf8").digest("hex") });
}

const runDir = runDirFor;

/** A ledger failure after the report file exists must not be mislabeled as a report-write failure. */
function recordWrittenReport(root: string, runId: string | undefined, path: string): void {
  if (!runId) return;
  try { recordRunReport(root, runId, path); }
  catch (e) { logEvent("report.run_record_failed", { run_id: runId, path, error: e instanceof Error ? e.message : String(e) }, "ERROR"); }
}

/** Keep what the end-to-end sweep did with each tool (ran, or why not) so the report can explain every tool that did not run. */
export function saveSweep(root: string, entries: SweepRecord[]): SweepRecord[] {
  try {
    const dir = runDir(root);
    const id = activeRun(root)?.run_id;
    const run = id ? runRecord(root, id) : null;
    if (run?.identity) entries = entries.map(entry => {
      if (!entry.returned || entry.selfCheck) return entry;
      const path = join(dir, `${entry.tool}.json`);
      try {
        const result = readJsonBounded(path) as StoredResult;
        if (result.run_id !== id) return entry;
        const identity = recordedStageIdentity(result);
        const mismatch = firstIdentityMismatch(run.identity!, identity);
        return mismatch ? { ...entry, identity, status: "INCOMPLETE", reason: mismatch } : { ...entry, identity };
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") logSwallowed("report.sweep_identity_unavailable", error);
        return entry;
      }
    });
    entries = entries.map(entry => ({
      ...entry,
      disposition: entry.disposition ?? (entry.status === "NOT_RUN" ? entry.causedBy ? "BLOCKED" : "SKIPPED"
        : entry.status === "ERROR" && entry.eventId && entry.invoked === false ? "BLOCKED"
          : entry.status === "ERROR" || entry.status === "REFUSED" || entry.status === "INCOMPLETE" ? entry.status : "COMPLETED"),
    }));
    writeFileSync(join(dir, "sweep-record.json"), JSON.stringify(entries), "utf8");
    if (id) for (const entry of entries) {
      const previous = run?.results.find(result => result.item === entry.tool);
      const status = entry.status === "REFUSED" ? "INCONCLUSIVE" : entry.status === "ERROR" ? "ERROR" : previous?.status ?? "NOT_TESTED";
      const completion: ScopeCompletionStatus = entry.status === "RAN" ? "COMPLETED" : entry.status;
      const provenance: ScopeProvenance | undefined = previous ? {
        source_binding_digest: previous.source_binding_digest ?? null, dede_export_digest: previous.dede_export_digest ?? null,
        scope_identity: previous.scope_identity ?? null, policy_identity: previous.policy_identity ?? null,
      } : undefined;
      recordRunOutcome(root, id, entry.tool, status, completion, entry.reason ?? entry.headline ?? `The sweep recorded ${completion}.`, provenance);
    }
  }
  catch (e) { logEvent("report.sweep_save_failed", { error: e instanceof Error ? e.message : String(e) }, "WARN"); }
  return entries;
}

function loadSweep(dir: string): SweepRecord[] {
  try { return readJsonBounded(join(dir, "sweep-record.json")) as SweepRecord[]; } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") logEvent("report.sweep_unreadable", { error: e instanceof Error ? e.message : String(e) }, "WARN"); return []; }
}

/**
 * Same as recordAndReport for a tool whose own input has no project folder (cdas_get_status, cdas_view_reports, cdas_acknowledge_submission):
 * the end-to-end run names the folder, and the tool's own arguments are stored without it.
 */
export function recordForRoot(root: string, tool: string, args: unknown, result: unknown, ms: number, config: LoadedConfig | undefined): string | null {
  return recordAndReport(tool, args, result, ms, config, root);
}

export type ReportWriteResult = { status: "WRITTEN"; path: string } | { status: "ERROR"; reason: string } | { status: "NOT_REQUESTED" };

function recordedOutcome(tool: string, text: string, isError: boolean): { status: Exclude<ReturnType<typeof parseEvidenceOutcome>, null>; completion: ScopeCompletionStatus; reason: string } {
  let parsed: unknown = null;
  try { parsed = JSON.parse(text); } catch (e) { logSwallowed("report_record.result_parse_failed", e, {}, "INFO"); /* preserve unstructured output */ }
  const completion = classifyResult(tool, parsed, isError).status;
  const object = parsed && typeof parsed === "object" ? parsed as Record<string, unknown> : null;
  const nested = object?.result && typeof object.result === "object" ? object.result as Record<string, unknown> : null;
  const raw = object?.status ?? nested?.status;
  let outcome = parseEvidenceOutcome(raw);
  if (outcome === null && completion === "REFUSED") outcome = "INCONCLUSIVE";
  if (outcome === null && raw === "EXECUTION_FAILED" && completion === "COMPLETED_WITH_FINDINGS") outcome = "FAIL";
  if (outcome === null && completion === "ERROR") outcome = "ERROR";
  const rawReasons = object?.reasons;
  const reasons = Array.isArray(rawReasons) ? rawReasons.filter((r: unknown): r is string => typeof r === "string") : [];
  const reason = typeof object?.reason === "string" ? object.reason : reasons.join("; ") || (outcome ? `The producer declared ${outcome}.` : `The operation ended ${completion.toLowerCase()} without declaring an evidence outcome.`);
  return { status: outcome ?? "NOT_TESTED", completion, reason };
}

export function recordAndReportDetailed(tool: string, args: unknown, result: unknown, ms: number, config: LoadedConfig | undefined, rootOverride?: string): ReportWriteResult {
  try {
    const root = rootOverride ?? (args as { root?: unknown } | null | undefined)?.root;
    const rootProblem = (r: string): string | null => {
      if (!isAbsolute(r)) return "the project folder must be an existing absolute path (for example E:/seo-mcp). A drive letter without a slash (E:seo-mcp) or a relative path is not accepted.";
      try { if (!statSync(r).isDirectory()) return "the path exists but is a file, not a folder."; } catch (e) { logSwallowed("report_record.root_problem_failed", e, {}, "INFO"); return "the folder does not exist."; }
      return null;
    };
    const problem = typeof root === "string" && root !== "" ? rootProblem(root) : null;
    if (typeof root === "string" && root !== "" && problem !== null) {
      // A root that is not an existing absolute folder (e.g. "E:seo-mcp", "E:/nope") cannot be reviewed: say so in a BLOCKED report and the run log, never silently.
      const text0 = (result as { content?: Array<{ type?: string; text?: string }> } | null | undefined)?.content?.find((c) => c.type === "text")?.text ?? "";
      const body = [
        `CDAS REPORT - BLOCKED (${tool})`,
        `Project folder given: ${root}`,
        `Why: ${problem}`,
        "Nothing was reviewed. Give the full path and run the tool again.",
        "",
        `Tool answer: ${text0.slice(0, 2000)}`,
        "",
      ].join("\n");
      const path = writeReport(`cdas-report-BLOCKED-${reportName(root)}.txt`, body, { config });
      logEvent("report.written", { path, blocked: true, tool, root, why: problem }, "WARN");
      const runId = activeRun(root)?.run_id;
      recordWrittenReport(root, runId, path);
      return { status: "WRITTEN", path };
    }
    if (typeof root !== "string" || root === "") return { status: "NOT_REQUESTED" }; // tool takes no project folder: nothing to report on
    const tr = result as { content?: Array<{ type?: string; text?: string }>; isError?: boolean } | null | undefined;
    const text = tr?.content?.find((c) => c.type === "text")?.text ?? "";
    const dir = runDir(root);
    // A refused second run is not a result of the run that is still going: it is never stored.
    if (tool === "cdas_test") { try { if ((JSON.parse(text) as { status?: unknown }).status === "RUN_IN_PROGRESS") return { status: "NOT_REQUESTED" }; } catch (e) { logSwallowed("report_record.text0_failed", e, {}, "INFO"); /* not JSON: store it */ } }
    const run = activeRun(root);
    let discovery = currentStage0() ? stage0DiscoverySummary(currentStage0()) : undefined;
    if (!discovery && tool === "cdas_stage0_preflight" && tr?.isError === true) {
      try { const body = JSON.parse(text) as { stage?: string; reason?: string }; discovery = { status: "ERROR", engine: "@cdas/dede", reason: body.reason ?? body.stage ?? "Stage 0 discovery did not produce an export" }; }
      catch (e) { logSwallowed("report_record.stage0_failure_parse", e, {}, "INFO"); discovery = { status: "ERROR", engine: "@cdas/dede", reason: text.slice(0, 1000) }; }
    }
    const recordId = run?.run_id ?? `standalone-${randomUUID()}`;
    const rec: StoredResult = { tool, args, isError: tr?.isError === true, ms, text: offloadLargeText(dir, tool, text), ...(discovery ? { discovery } : {}), run_id: recordId, build_id: buildId(), recorded_at: systemClock.nowIso() };
    const runId = run?.run_id;
    if (runId) {
      const outcome = recordedOutcome(tool, text, tr?.isError === true);
      const stage0 = currentStage0();
      const provenance: ScopeProvenance | undefined = stage0 ? {
        source_binding_digest: stage0.source_binding_digest, dede_export_digest: stage0.dede_export?.digest ?? null,
        scope_identity: stage0.dede_export?.scope_identity ?? null, policy_identity: stage0.dede_export?.policy_identity ?? null,
      } : undefined;
      recordRunOutcome(root, runId, tool, outcome.status, outcome.completion, outcome.reason, provenance);
    }
    writeFileSync(join(dir, `${tool}.json`), JSON.stringify(rec), "utf8");
    const stored: StoredResult[] = [];
    for (const f of readdirSync(dir).sort()) {
      if (!TOOL_RESULT_FILE.test(f)) continue;
      try { stored.push(readJsonBounded(join(dir, f)) as StoredResult); } catch (e) { logEvent("report.result_unreadable", { file: f, error: e instanceof Error ? e.message : String(e) }, "WARN"); /* skipped; the next request rewrites it */ }
    }
    const name = reportName(root);
    const sweepRecord = run ? loadSweep(dir) : [];
    const generatedAt = systemClock.nowIso();
    const reportRunId = recordId;
    const stage0ForReport = currentStage0();
    if (stage0ForReport?.dede && stage0ForReport.dede_environment_export && stage0ForReport.dede_export) logEvent("dede.consumer.used", { consumer: "python-report-viewer-artifact", review_id: stage0ForReport.review_id, artifact: stage0ForReport.dede_export.path, digest: stage0ForReport.dede_export.digest, environment_artifact: stage0ForReport.dede_environment_export.path, environment_digest: stage0ForReport.dede_environment_export.digest, validation: "VERIFIED", output: "DEDE Discovery Evidence" }, "DEBUG");
    let reviewDiagnostics: ReturnType<typeof reviewLogSnapshot> | undefined;
    if (stage0ForReport?.dede) {
      try { reviewDiagnostics = reviewLogSnapshot(stage0ForReport.review_id); }
      catch (error) { logEvent("report.dede_diagnostics_unavailable", { review_id: stage0ForReport.review_id, reason: error instanceof Error ? error.message : "unknown" }, "WARN"); }
    }
    const dedeDiscoveryEvidence = stage0ForReport?.dede && stage0ForReport.dede_environment_export ? {
      schema: "cdas.cdas_report_dede_evidence.v1",
      review_id: stage0ForReport.review_id,
      source_binding_digest: stage0ForReport.source_binding_digest,
      dede_export: stage0ForReport.dede_export,
      environment_discovery_export: {
        schema: stage0ForReport.dede_environment_export.schema,
        digest: stage0ForReport.dede_environment_export.digest,
        source_digest: stage0ForReport.dede_environment_export.source_digest,
        binding: stage0ForReport.dede_environment_export.binding,
      },
      profile: stage0ForReport.dede,
      environment_discovery: stage0ForReport.dede_environment_export.value,
      ...(reviewDiagnostics ? { review_diagnostics: reviewDiagnostics } : {}),
    } : undefined;
    const meta = { runId: reportRunId, buildId: buildId(), runRecord: reportRunId ? runRecord(root, reportRunId) : null, ...(dedeDiscoveryEvidence ? { dedeDiscoveryEvidence } : {}) };
    const runResults = stored.filter((result) => result.run_id === recordId);
    let parts = buildReportParts(name, root, runResults, generatedAt, sweepRecord, meta);
    // Each tool's full result goes to its own file. A sidecar that cannot be written is logged, and that tool's full result is printed in the main report instead.
    const failedSidecars: string[] = [];
    for (const s of parts.sidecars) {
      try {
        if (s.header === null) writeReportArtifactSidecar(s.file, s.text, { config, root });
        else writeReportSidecar(s.file, s.header, s.text, { config, root });
      }
      catch (e) { failedSidecars.push(s.tool); logEvent("report.sidecar_failed", { tool: s.tool, file: s.file, error: e instanceof Error ? e.message : String(e) }, "WARN"); }
    }
    if (failedSidecars.length) parts = buildReportParts(name, root, runResults, generatedAt, sweepRecord, { ...meta, failedSidecars });
    const path = writeReport(`cdas-report-${name}.txt`, parts.main, { config, root });
    const runManifest = currentDedeReview()?.runManifest;
    logEvent("report.published", { review_id: stage0ForReport?.review_id, run_id: reportRunId, manifest_digest: runManifest?.digest,
      execution_complete: runManifest?.executionComplete, results: runResults.length,
      uninvoked: sweepRecord.filter(row => row.invoked === false).length, sidecars_failed: failedSidecars.length });
    recordWrittenReport(root, run?.run_id, path);
    return { status: "WRITTEN", path };
  } catch (e) {
    const reason = e instanceof Error ? e.message : String(e);
    logEvent("report.failed", { error: reason }, "ERROR");
    const root = rootOverride ?? (args as { root?: unknown } | null | undefined)?.root;
    if (typeof root === "string" && root !== "") {
      const runId = activeRun(root)?.run_id;
      if (runId) {
        try { recordRunReport(root, runId, null, reason); }
        catch (recordError) { logEvent("report.run_record_failed", { run_id: runId, error: recordError instanceof Error ? recordError.message : String(recordError) }, "ERROR"); }
      }
    }
    return { status: "ERROR", reason };
  }
}

/** Backward-compatible path-only helper for non-interactive callers. */
export function recordAndReport(tool: string, args: unknown, result: unknown, ms: number, config: LoadedConfig | undefined, rootOverride?: string): string | null {
  const outcome = recordAndReportDetailed(tool, args, result, ms, config, rootOverride);
  return outcome.status === "WRITTEN" ? outcome.path : null;
}
