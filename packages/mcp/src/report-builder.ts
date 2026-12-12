/* eslint-disable @typescript-eslint/no-explicit-any */
import { createHash } from "node:crypto";
import { join, relative, resolve, sep } from "node:path";
import { digestBytes } from "@cdas/dede";
import { readDedeBytes } from "./dede-storage.js";
import { resolveCacheRoot } from "./cache-root.js";
import { TOOL_NAMES } from "./status.js";
import { TOOL_PURPOSE } from "./tool-purpose.js";
import { pathOrigin, sourceStem, type PathOrigin } from "./report-origin.js";
import { logSwallowed, systemClock } from "@cdas/core";
import type { RunIdentity, RunRecord } from "./run-state.js";

/**
 * Builds the plain-text CDAS report (`cdas-report-<name>.txt`) from the raw results of whichever tools have run for a project.
 * It states only what the stored results say. A tool that has not run is listed as not run, with no reason invented:
 * CDAS reports wherever the review stopped, whether that was a finished run, a stop at one test, or a request for only some tests.
 */

export interface StoredResult {
  tool: string; args: unknown; isError: boolean; ms: number; text: string;
  /** Immutable Stage 0 DEDE provenance captured with this tool result. */
  discovery?: Record<string, unknown> | undefined;
  /** Which cdas_test run produced this result, which CDAS build ran it, and when. Older files lack these and read as "run unknown". */
  run_id?: string; build_id?: string; recorded_at?: string;
}
interface Parsed { rec: StoredResult; parsed: any }

function reportTestInterpretation(reference: any): { status: string; execution_complete: boolean | null; results?: unknown[] } {
  const executionComplete = typeof reference?.executionComplete === "boolean" ? reference.executionComplete : null;
  if (!reference || typeof reference.path !== "string" || typeof reference.digest !== "string") return { status: "MISSING_MANIFEST_REFERENCE", execution_complete: executionComplete };
  try {
    const cache = resolveCacheRoot();
    const base = join(cache, "dede");
    const target = resolve(reference.path);
    const rel = relative(base, target);
    if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || resolve(base, rel) !== target) return { status: "UNAVAILABLE", execution_complete: executionComplete };
    const bytes = readDedeBytes(base, target, 64 * 1024 * 1024);
    if (digestBytes(bytes) !== reference.digest) return { status: "DIGEST_MISMATCH", execution_complete: executionComplete };
    const manifest = JSON.parse(bytes.toString("utf8")) as { schema?: unknown; actions?: unknown };
    if (manifest.schema !== "cdas.dede_run_manifest.v1" || !Array.isArray(manifest.actions)) return { status: "UNAVAILABLE", execution_complete: executionComplete };
    const results = manifest.actions.filter((action: any) => typeof action?.purpose === "string" && action.purpose.startsWith("test"))
      .map((action: any) => {
        const host = action.hostResults;
        const value = host?.status === "available" ? host.value : undefined;
        return { action: `${String(action.group ?? "unknown")}:${String(action.id ?? "unknown")}`, purpose: action.purpose,
          hostResults: value ? { status: "available", value: { authority: value.authority, verdict: value.verdict, discovered: value.discovered, executed: value.executed, passed: value.passed, failed: value.failed, skipped: value.skipped, complete: value.complete } } : host ?? { status: "absent", reason: "No interpreted test verdict was recorded" } };
      });
    return { status: "AVAILABLE", execution_complete: executionComplete, results };
  } catch (error) {
    logSwallowed("report_builder.test_interpretation_unavailable", error, {}, "INFO");
    return { status: (error as NodeJS.ErrnoException)?.code === "ENOENT" ? "MISSING_MANIFEST" : "UNAVAILABLE", execution_complete: executionComplete };
  }
}

const n = (a: unknown): number => (Array.isArray(a) ? a.length : 0);
const pathOf = (o: any): string | null => {
  const p = o?.location?.path ?? o?.path ?? o?.file ?? o?.location?.file;
  return typeof p === "string" ? p : null;
};
const loc = (o: any): string => {
  const l = o?.location ?? o;
  const p = pathOf(o);
  return p ? `${p}${l?.line != null ? ":" + l.line : ""}${l?.column != null ? ":" + l.column : ""}` : "(no location)";
};

interface Finding { tool: string; id: string; where: string; status: string; origin: string; msg: string; evidence: string }
function collectFindings(o: any, tool: string, acc: Finding[]): void {
  if (Array.isArray(o)) { for (const x of o) collectFindings(x, tool, acc); return; }
  if (o === null || typeof o !== "object") return;
  const id = o.rule_id ?? o.ruleId ?? o.rule ?? o.check_id ?? o.code ?? o.kind_id;
  const p = pathOf(o);
  const msg = o.message ?? o.summary ?? o.description ?? o.reason ?? o.detail;
  if (typeof id === "string" && p !== null && (typeof msg === "string" || typeof o.evidence === "string")) {
    acc.push({ tool, id, where: loc(o), status: String(o.status ?? o.verdict ?? o.severity ?? o.result ?? ""), origin: String(o.origin ?? ""), msg: typeof msg === "string" ? msg : "", evidence: typeof o.evidence === "string" ? o.evidence : "" });
  }
  for (const v of Object.values(o)) if (v && typeof v === "object") collectFindings(v, tool, acc);
}

/** The honest outcomes a tool can have in a report (NOT_RUN is a tool with no result at all). */
export type ToolStatus = "COMPLETED" | "COMPLETED_WITH_FINDINGS" | "INCOMPLETE" | "ERROR" | "REFUSED";
export type SweepStatus = ToolStatus | "NOT_RUN";

const STATUS_KEYS = new Set(["status", "outcome", "result", "verdict", "overall_result"]);
const INCOMPLETE_VALUES = new Set(["SKIPPED", "NOT_TESTED", "NOT_PERFORMED", "INCOMPLETE", "TARGET_NOT_READY", "TIME_BUDGET_CAPPED"]);
const FINDING_VALUES = new Set(["FAIL", "FAILED", "VIOLATED", "VULNERABLE", "CONFIRMED", "FINDING", "FOUND", "REFUTED"]);
const FINDING_ARRAYS = new Set(["vulnerabilities", "secrets", "workflow_alerts", "findings", "violations"]);
const PASS_VALUES = new Set(["PASS", "PASSED", "OK", "INFO", "NOT_APPLICABLE", "COMPLETED", ""]);
const INCOMPLETE_TEXT = /TARGET_NOT_READY|TIME_BUDGET_CAPPED/;
const SCAN_LIMIT = 200000;
const BUILD_TEST_INCOMPLETE = new Set(["BLOCKED", "NEEDS_SPECIFICATION", "BUILT_UNAPPROVED", "AWAITING_APPROVAL", "RESOURCE_LIMIT", "BUILD_NOT_RUN"]);

/** Walks a parsed result once: the first not-performed part or reason code that says the work was cut short, and whether findings exist. */
function scan(o: any): { incomplete: string | null; findings: boolean } {
  let incomplete: string | null = null;
  let findings = false;
  let seen = 0;
  const walk = (v: any, key: string, depth: number): void => {
    if (++seen > SCAN_LIMIT || depth > 12) return;
    if (typeof v === "string") {
      if (incomplete === null && INCOMPLETE_TEXT.test(v)) incomplete = v.length > 240 ? v.slice(0, 240) + "..." : v;
      if (STATUS_KEYS.has(key)) {
        if (incomplete === null && INCOMPLETE_VALUES.has(v)) incomplete = `${key} is ${v}`;
        if (FINDING_VALUES.has(v)) findings = true;
      }
      return;
    }
    if (Array.isArray(v)) {
      if (FINDING_ARRAYS.has(key) && v.length > 0) findings = true;
      for (const x of v) walk(x, key, depth + 1);
      return;
    }
    if (v !== null && typeof v === "object") for (const [k, x] of Object.entries(v)) {
      if (k === "compliance" || k === "derived_from_code") continue;
      walk(x, k, depth + 1);
    }
  };
  walk(o, "", 0);
  return { incomplete, findings };
}

/**
 * Decides, from a tool's own answer alone, whether the tool did its job. Pure and deterministic.
 *  - ERROR: the tool failed (a tool fault, not a finding about the code).
 *  - INCOMPLETE: the tool answered but did not do its job: target never ready, time budget cut it short, or a part was not performed.
 *  - COMPLETED_WITH_FINDINGS: the tool did its job and found something (a failing result, a located finding, a vulnerability).
 *  - COMPLETED: the tool did its job and found nothing to report.
 */
export function classifyResult(tool: string, parsed: any, isError: boolean): { status: ToolStatus; reason?: string } {
  const firstReason = (): string | undefined => {
    const r = reasonsOf(parsed);
    return r.length ? (r[0]!.length > 300 ? r[0]!.slice(0, 300) + "..." : r[0]) : undefined;
  };
  if (parsed === null || typeof parsed !== "object") return isError ? { status: "ERROR", reason: "the tool returned an error result with no structured answer" } : { status: "COMPLETED" };
  if (parsed.status === "REFUSED" || parsed.result?.status === "REFUSED") return { status: "REFUSED", reason: firstReason() ?? "the tool refused the request" };
  if (tool === "cdas_build" || tool === "cdas_test") {
    const st = String(parsed.status ?? "");
    if (st === "EXECUTED") {
      if (Array.isArray(parsed.commands) && parsed.commands.some((command: { outcome?: string; exit_code?: number | null }) =>
        command.outcome !== "EXITED" || command.exit_code !== 0)) {
        return { status: "INCOMPLETE", reason: "a required command lacks a successful observed exit" };
      }
      if (parsed.run_manifest?.executionComplete === false) return { status: "INCOMPLETE", reason: "the run manifest reports incomplete execution evidence" };
      if (parsed.not_tested?.length) return { status: "INCOMPLETE", reason: "some required tests were not executed" };
      if (tool === "cdas_test" && Array.isArray(parsed.run_manifest?.runtimeCoverage) &&
        parsed.run_manifest.runtimeCoverage.some((project: { entryPoints?: number; observedAttempts?: number; status?: string }) =>
          (project.entryPoints ?? 0) > 0 && ((project.observedAttempts ?? 0) < (project.entryPoints ?? 0) || project.status === "ATTEMPT_WITHOUT_TEST_RESULT"))) {
        return { status: "INCOMPLETE", reason: "required project test evidence is missing" };
      }
      return { status: "COMPLETED" };
    }
    if (st === "NOT_APPLICABLE") return { status: "COMPLETED" };
    if (st === "EXECUTION_FAILED") {
      const observedFailure = Array.isArray(parsed.commands) && parsed.commands.some((command: { outcome?: string; exit_code?: number | null }) =>
        command.outcome === "EXITED" && typeof command.exit_code === "number" && command.exit_code !== 0,
      );
      if (Array.isArray(parsed.commands) && !observedFailure) return { status: "INCOMPLETE", reason: firstReason() ?? "required execution evidence is incomplete" };
      return { status: "COMPLETED_WITH_FINDINGS", reason: firstReason() ?? "a build or test command exited non-zero" };
    }
    if (BUILD_TEST_INCOMPLETE.has(st)) return { status: "INCOMPLETE", reason: firstReason() ? `${st}: ${firstReason()}` : st };
  }
  if (isError) return { status: "ERROR", reason: firstReason() ?? `the tool reported an error (status ${String(parsed.status ?? "unknown")})` };
  if (tool === "cdas_submission_report" && parsed.schema === "cdas.submission_report_result.v1") {
    // Require the submission receipt rather than interpreting unrelated nested statuses.
    const receipt = [parsed.submission_id, parsed.report_digest, parsed.frozen_digest];
    if (receipt.every(value => typeof value === "string" && value.length > 0) && parsed.report && typeof parsed.report === "object") return { status: "COMPLETED" };
    return { status: "INCOMPLETE", reason: "submission receipt is missing required identity or report evidence" };
  }
  if (tool === "cdas_supply_chain_review" && parsed.operation === tool && parsed.receipt) {
    return parsed.status === "READY_FOR_REVIEW" && Array.isArray(parsed.receipt.analysis_inventory)
      ? { status: "COMPLETED" }
      : { status: "INCOMPLETE", reason: firstReason() ?? "supply-chain evidence has unmet readiness criteria" };
  }
  if (tool === "cdas_stage0_preflight" && (parsed.schema === "cdas.stage0_preflight.v1" || parsed.schema === "cdas.stage0_intake.v3" || (parsed.source_binding && parsed.discovery_evidence) || (parsed.source_binding_digest && parsed.dede))) {
    return { status: "COMPLETED" };
  }
  if (tool === "cdas_analyze_python") {
    if (parsed.status === "NOT_APPLICABLE") return { status: "COMPLETED" };
    if (parsed.files && parsed.gate && typeof parsed.gate === "object") {
      const located: Finding[] = [];
      collectFindings(parsed, tool, located);
      return located.some((f) => !PASS_VALUES.has(f.status.toUpperCase())) ? { status: "COMPLETED_WITH_FINDINGS" } : { status: "COMPLETED" };
    }
  }
  if (tool === "cdas_inventory" && parsed.files && typeof parsed.files === "object" && parsed.gate && typeof parsed.gate === "object") {
    const located: Finding[] = [];
    collectFindings(parsed, tool, located);
    return located.some((f) => !PASS_VALUES.has(f.status.toUpperCase())) ? { status: "COMPLETED_WITH_FINDINGS" } : { status: "COMPLETED" };
  }
  if (tool === "cdas_get_context" && typeof parsed.digest === "string" && parsed.digest.length > 0) {
    return { status: "COMPLETED" };
  }
  if (tool === "cdas_trace_dataflow" && ((parsed.dataflow && typeof parsed.dataflow === "object") || Array.isArray(parsed.flows))) {
    const located: Finding[] = [];
    collectFindings(parsed, tool, located);
    const flows = Array.isArray(parsed.dataflow?.flows) ? parsed.dataflow.flows : Array.isArray(parsed.flows) ? parsed.flows : [];
    return located.some((f) => !PASS_VALUES.has(f.status.toUpperCase())) || flows.length > 0 ? { status: "COMPLETED_WITH_FINDINGS" } : { status: "COMPLETED" };
  }
  if (tool === "cdas_challenge_plan" && parsed.readiness && typeof parsed.readiness.verdict === "string") {
    const located: Finding[] = [];
    collectFindings(parsed, tool, located);
    return located.some((f) => !PASS_VALUES.has(f.status.toUpperCase())) ? { status: "COMPLETED_WITH_FINDINGS" } : { status: "COMPLETED" };
  }
  if (tool === "cdas_evaluate_design" && parsed && typeof parsed === "object") {
    const overall = String(parsed.details?.overall_result ?? parsed.details?.receipt?.overall_result ?? parsed.status ?? "");
    if (overall === "FAIL") return { status: "COMPLETED_WITH_FINDINGS" };
    if (parsed.schemaVersion === "cdas.operation_result.v1" && parsed.operation === "cdas_evaluate_design" && parsed.details?.receipt) {
      if (parsed.status === "INCONCLUSIVE") return { status: "INCOMPLETE", reason: firstReason() ?? "design evaluation was inconclusive" };
      const hasMalformedSpec = Array.isArray(parsed.reasonCodes) && parsed.reasonCodes.some((r: string) => /Malformed requirements/i.test(r));
      if (hasMalformedSpec) return { status: "INCOMPLETE", reason: firstReason() ?? "NEEDS_SPECIFICATION" };
      return { status: "COMPLETED" };
    }
  }
  if (parsed.schema === "cdas.adversary_derived_runs.v1" && Array.isArray(parsed.services)) {
    if (parsed.services.length === 0) return { status: "INCOMPLETE", reason: firstReason() ?? "no runnable services derived" };
    let hasFindings = false;
    for (const entry of parsed.services) {
      const sub = entry?.result;
      if (!sub || typeof sub !== "object") return { status: "INCOMPLETE", reason: "service result missing" };
      const topSubStatus = String(sub.status ?? sub.result?.status ?? sub.head?.status ?? "");
      if (topSubStatus === "NOT_PERFORMED" || topSubStatus === "INCOMPLETE") {
        return { status: "INCOMPLETE", reason: firstReason() ?? `${topSubStatus}` };
      }
      const subAdmissible = sub.admissible === true || sub.result?.admissible === true || sub.head?.admissible === true || sub.coverage?.adversary?.status === "PERFORMED";
      const subLocated: Finding[] = [];
      collectFindings(sub, tool, subLocated);
      const hasProbeFindings = Array.isArray(sub.attack_probes?.findings) && sub.attack_probes.findings.length > 0;
      const hasStaticFindings = Array.isArray(sub.static?.findings) && sub.static.findings.length > 0;
      if (subLocated.some((f) => !PASS_VALUES.has(f.status.toUpperCase())) || hasProbeFindings || hasStaticFindings) hasFindings = true;
      if (!subAdmissible) {
        const subClass = classifyResult(tool, sub, false);
        if (subClass.status === "ERROR" || subClass.status === "INCOMPLETE") return subClass;
        if (subClass.status === "COMPLETED_WITH_FINDINGS") hasFindings = true;
      }
    }
    return hasFindings ? { status: "COMPLETED_WITH_FINDINGS" } : { status: "COMPLETED" };
  }
  if (parsed.interface_applicability?.status === "NO_APPLICABLE_INTERFACE") {
    const located: Finding[] = [];
    collectFindings(parsed, tool, located);
    const hasStaticFindings = located.some((f) => !PASS_VALUES.has(f.status.toUpperCase())) || (Array.isArray(parsed.static?.findings) && parsed.static.findings.length > 0);
    return hasStaticFindings ? { status: "COMPLETED_WITH_FINDINGS" } : { status: "COMPLETED" };
  }
  const s = scan(parsed);
  if (s.incomplete !== null) {
    // "status is NOT_PERFORMED" says nothing; when the answer carries a stated reason (ADVERSARY_CONFIG_MISSING, TARGET_NOT_READY ...), report that.
    const generic = /^\w+ is [A-Z_]+$/.test(s.incomplete);
    return { status: "INCOMPLETE", reason: (generic ? firstReason() : undefined) ?? s.incomplete };
  }
  const located: Finding[] = [];
  collectFindings(parsed, tool, located);
  if (s.findings || located.some((f) => !PASS_VALUES.has(f.status.toUpperCase()))) return { status: "COMPLETED_WITH_FINDINGS" };
  return { status: "COMPLETED" };
}

function statusOf(r: Parsed, tool: string): string {
  if (r.parsed === null) return (r.rec.text.split("\n")[0] ?? "").slice(0, 160);
  const p = r.parsed;
  if (p.schema === "cdas.adversary_derived_runs.v1" && Array.isArray(p.services)) {
    const count = p.services.length;
    if (tool === "cdas_test_transport" || tool === "cdas_test_buffer") {
      const staticFindings = p.services.reduce((acc: number, s: any) => acc + (Array.isArray(s?.result?.static?.findings) ? s.result.static.findings.length : 0), 0);
      return `COMPLETED (${count} services; static findings: ${staticFindings})`;
    }
    return `COMPLETED (${count} services)`;
  }
  switch (tool) {
    case "cdas_inventory": return `COMPLETED: ${p.files?.total} files, ${n(p.endpoints)} endpoints, inventory gate clean=${p.gate?.clean} (${n(p.gate?.blockers)} blockers)`;
    case "cdas_analyze_python": return p.status === "NOT_APPLICABLE" ? "NOT_APPLICABLE" : `COMPLETED: ${n(p.files)} Python files, ${n(p.structures)} structures, ${n(p.call_observations)} risky-call observations, gate clean=${p.gate?.clean}`;
    case "cdas_get_context": return `COMPLETED: context envelope digest ${p.digest}`;
    case "cdas_environment_plan": {
      const units: any[] = p.resolution?.units ?? [];
      return `COMPLETED: ${units.length} unit(s) (${units.map((u) => `${u.id}[${u.platform?.value ?? "?"}:${u.dependencies?.status ?? "?"}]`).join(", ")})`;
    }
    case "cdas_build":
    case "cdas_test": {
      const cmds: any[] = p.commands ?? [];
      const ok = cmds.filter((c) => c.outcome === "EXITED" && c.exit_code === 0).length;
      return `${p.status ?? "UNKNOWN"}${cmds.length > 0 ? ` (${ok}/${cmds.length} commands exit 0)` : ""}`;
    }
    case "cdas_trace_dataflow": return `COMPLETED: ${n(p.dataflow?.flows ?? p.flows)} flows`;
    case "cdas_get_attack_graph": return `COMPLETED: ${n(p.entries)} entries, ${n(p.edges)} edges`;
    case "cdas_challenge_plan": return `COMPLETED: readiness ${p.readiness?.verdict} (${n(p.readiness?.blockers)} blockers)`;
    case "cdas_submission_report": return `COMPLETED: submission ${p.submission_id}`;
    case "cdas_mutate_request": return `COMPLETED: ${n(p.cases)} cases generated`;
    case "cdas_test_authorization": return String(p.head?.status ?? p.status);
    case "cdas_test_transport":
    case "cdas_test_buffer": return `runtime ${p.result?.status}; static rules (${p.static?.mode ?? "?"}): ${n(p.static?.findings)} findings`;
    case "cdas_endpoint_coverage": return String(p.result?.status ?? p.coverage?.status);
    default: return String(p.status ?? p.result?.status ?? p.kind ?? "COMPLETED (no status field; see the full results)");
  }
}

function reasonsOf(p: any): string[] {
  if (!p || typeof p !== "object") return [];
  const out: string[] = [];
  for (const k of ["reason", "reasons", "reasonCodes", "limitations"]) for (const src of [p, p.result, p.head]) {
    const v = src?.[k];
    if (typeof v === "string") out.push(v); else if (Array.isArray(v)) out.push(...v.filter((x: unknown): x is string => typeof x === "string"));
  }
  return [...new Set(out)];
}

/** Order-stable text form of any JSON value. */
function render(w: (s?: string) => void, v: any, ind = "", key: string | null = null): void {
  const pre = key === null ? ind : `${ind}${key}: `;
  if (v === null || typeof v !== "object") {
    w(pre + (typeof v === "string" ? (v.includes("\n") ? `|\n${v.split("\n").map((l) => ind + "    " + l).join("\n")}` : v) : JSON.stringify(v)));
    return;
  }
  if (Array.isArray(v)) {
    if (v.length === 0) { w(pre + "[] (none)"); return; }
    if (v.every((x) => x === null || typeof x !== "object")) {
      const flat = v.map((x) => (typeof x === "string" ? x : JSON.stringify(x)));
      if (flat.join(", ").length < 100 && flat.every((x) => !x.includes(","))) { w(pre + `[${flat.join(", ")}]`); return; }
      w(pre + `(${v.length})`);
      flat.forEach((x, i) => w(`${ind}  - [${i + 1}] ${x}`));
      return;
    }
    w(pre + `(${v.length} items)`);
    v.forEach((x, i) => { w(`${ind}  - item ${i + 1}/${v.length}`); render(w, x, ind + "      "); });
    return;
  }
  const keys = Object.keys(v);
  if (keys.length === 0) { w(pre + "{} (empty)"); return; }
  // A source location (exactly path, line, column and optionally symbol) is one line: path:line:column [symbol=name]. Any other object is printed key by key.
  if (typeof v.path === "string" && "line" in v && "column" in v && keys.every((k) => k === "path" || k === "line" || k === "column" || k === "symbol")
    && (v.line === null || typeof v.line === "number") && (v.column === null || typeof v.column === "number")) {
    w(`${pre}${v.path}:${v.line}:${v.column}${v.symbol != null ? ` [symbol=${String(v.symbol)}]` : ""}`);
    return;
  }
  if (key !== null) w(`${ind}${key}:`);
  for (const k of keys) render(w, v[k], key === null ? ind : ind + "  ", k);
}

/** What the end-to-end sweep did with one tool (from test-sweep.ts). */
export interface SweepRecord {
  tool: string;
  /** `RAN` is the older spelling, read as COMPLETED. */
  status: SweepStatus | "RAN";
  reason?: string; headline?: string; probe?: string;
  /** The run itself performs this tool (cdas_test, cdas_build, the submission pair): its stored result is the authority, not this entry. */
  own?: boolean;
  invoked?: boolean;
  returned?: boolean;
  causedBy?: string;
  eventId?: string;
  selfCheck?: boolean;
  evidenceSha256?: string | null;
  identity?: StageIdentity;
  disposition?: "COMPLETED" | "BLOCKED" | "SKIPPED" | "REFUSED" | "ERROR" | "INCOMPLETE";
  executionIdentity?: { recipe: string | null; plan: string | null; manifest: string | null; image: string | null };
}

export interface StageIdentity {
  findings_path?: string | null;
  build_id: string | null;
  source_binding_digest: string | null;
  scope_identity: string | null;
  policy_identity: string | null;
  dede_export_digest: string | null;
  environment_discovery_digest: string | null;
}

export function recordedStageIdentity(result: StoredResult): StageIdentity {
  const discovery = result.discovery;
  const value = (input: unknown) => typeof input === "string" ? input : null;
  return {
    build_id: result.build_id ?? null,
    findings_path: value(discovery?.findings_path),
    source_binding_digest: value(discovery?.source_binding_digest ?? discovery?.source_snapshot_id),
    scope_identity: value(discovery?.scope_identity),
    policy_identity: value(discovery?.policy_identity),
    dede_export_digest: value(discovery?.export_digest),
    environment_discovery_digest: value((discovery?.environment_export as { digest?: string } | undefined)?.digest),
  };
}

export function firstIdentityMismatch(expected: RunIdentity, observed: StageIdentity): string | undefined {
  for (const key of Object.keys(observed) as Array<keyof StageIdentity>) {
    if (expected[key] != null && observed[key] != null && expected[key] !== observed[key]) {
      return `Identity mismatch at ${key}. Expected ${expected[key]}, observed ${observed[key]}.`;
    }
  }
  return undefined;
}

/** Who produced the report: the run it belongs to and the CDAS build that wrote it. */
export interface ReportMeta {
  runId?: string | undefined; buildId?: string | undefined;
  runRecord?: RunRecord | null | undefined;
  /** Tools whose sidecar file could not be written: their full result is printed in the main report instead, so nothing is lost. */
  failedSidecars?: readonly string[] | undefined;
  /** Complete validated Stage 0 profile and environment discovery, included in the report artifact. */
  dedeDiscoveryEvidence?: Record<string, unknown> | undefined;
}

/** One tool's full result, kept in its own file next to the report. `header` is the file's first line; an unchanged header means an unchanged file. */
export interface ReportSidecar { tool: string; file: string; header: string | null; text: string; sha256: string }
export interface ReportParts { main: string; sidecars: ReportSidecar[] }

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const sevRank = (s: string): number => { const i = SEVERITY_ORDER.indexOf(s.toUpperCase()); return i < 0 ? SEVERITY_ORDER.length : i; };

interface ToolState { status: SweepStatus; reason?: string | undefined }

export function buildReport(name: string, root: string, stored: StoredResult[], generatedAt: string = systemClock.nowIso(), sweep: SweepRecord[] = [], meta: ReportMeta = {}): string {
  return buildReportParts(name, root, stored, generatedAt, sweep, meta).main;
}

/** The report in two parts: the main file (summary, sections 1-4, and an index of every tool's full result) and one sidecar file per tool holding that full result. */
export function buildReportParts(name: string, root: string, stored: StoredResult[], generatedAt: string = systemClock.nowIso(), sweep: SweepRecord[] = [], meta: ReportMeta = {}): ReportParts {
  const results: Record<string, Parsed> = {};
  const excluded = new Map<string, string>();
  const identity = meta.runRecord?.identity;
  for (const rec of stored) {
    if (identity && meta.runId && rec.run_id === meta.runId) {
      const mismatch = firstIdentityMismatch(identity, recordedStageIdentity(rec));
      if (mismatch) { excluded.set(rec.tool, mismatch); continue; }
    }
    if (meta.runId !== undefined && rec.run_id !== meta.runId) continue;
    let parsed: any = null;
    try { parsed = JSON.parse(rec.text); } catch (e) { logSwallowed("report_builder.build_report_failed", e, {}, "INFO"); /* plain-text result */ }
    results[rec.tool] = { rec, parsed };
  }
  const W: string[] = [];
  const w = (s = ""): void => { W.push(s); };
  const hr = (c = "="): void => w(c.repeat(110));
  const sidecars: ReportSidecar[] = [];
  const failed = new Set(meta.failedSidecars ?? []);
  // One honest status per tool. A tool the end-to-end run reported on takes the run's word (the gate self-check knows which refusals are the
  // expected answer); the tools the run performs itself, and tools called on their own, are judged from their stored result.
  const sweepBy = new Map(sweep.map((e) => [e.tool, e]));
  const state = new Map<string, ToolState>();
  for (const t of TOOL_NAMES) {
    const sw = sweepBy.get(t);
    const r = results[t];
    const mismatch = excluded.get(t);
    if (mismatch) { state.set(t, { status: "INCOMPLETE", reason: mismatch }); continue; }
    if (sw && !sw.own) {
      // The sweep often keeps only a generic "status is X"; the stored answer names the real cause (for example ADVERSARY_CONFIG_MISSING).
      const generic = sw.reason === undefined || /^status is [A-Z_]+$/.test(sw.reason);
      const specific = generic && r ? reasonsOf(r.parsed)[0] : undefined;
      state.set(t, { status: sw.status === "RAN" ? "COMPLETED" : sw.status, reason: sw.invoked === undefined ? specific ?? sw.reason : sw.reason });
    }
    else if (r) { const c = classifyResult(t, r.parsed, r.rec.isError); state.set(t, { status: c.status, reason: c.reason }); }
    else state.set(t, { status: "NOT_RUN", reason: sw?.reason });
  }
  // A tool the run called with a stand-in input (no real finding, receipt or signature exists) and that refused it did what it should: that is not a CDAS fault.
  const standIn = new Set(sweep.filter((e) => e.probe && e.invoked === undefined && !e.eventId).map((e) => e.tool));
  const refusedStandIn = TOOL_NAMES.filter((t) => standIn.has(t) && state.get(t)!.status === "ERROR");
  const isFault = (t: string): boolean => state.get(t)!.status === "ERROR" && !standIn.has(t);
  const count = (st: SweepStatus): number => TOOL_NAMES.filter((t) => state.get(t)!.status === st && (st !== "ERROR" || isFault(t))).length;
  const listTools = (st: SweepStatus): string[] => TOOL_NAMES.filter((t) => state.get(t)!.status === st && (st !== "ERROR" || isFault(t)));
  const notRan = listTools("NOT_RUN");

  hr(); w(`CDAS CODE REVIEW REPORT: ${name}`); w(`Codebase root: ${root}`); hr();
  w(`Generated: ${generatedAt}.`);
  w(`Completed ${count("COMPLETED")}; with findings ${count("COMPLETED_WITH_FINDINGS")}; incomplete ${count("INCOMPLETE")}; errored ${count("ERROR")}; refused ${count("REFUSED")}; ${refusedStandIn.length ? `refused a stand-in input ${refusedStandIn.length}; ` : ""}not run ${count("NOT_RUN")} (of ${TOOL_NAMES.length}). Run ${meta.runId ?? "unknown"}, build ${meta.buildId ?? "unknown"}.`);
  const sharedFailures = new Map(sweep.filter(row => row.eventId && row.status === "ERROR").map(row => [row.eventId!, row.reason]));
  for (const [id, reason] of sharedFailures) w(`Shared failure ${id}: ${reason ?? "unknown"}.`);
  if (sweep.length) {
    w("Tool outcomes (completion, invocation, response):");
    for (const [tool, outcome] of state) {
      const row = sweepBy.get(tool);
      w(`- ${tool}: ${outcome.status}; invoked=${row?.invoked ?? "unknown"}; returned=${row?.returned ?? "unknown"}${row?.disposition ? `; disposition=${row.disposition}` : ""}${row?.selfCheck ? "; synthetic release self-check" : ""}${row?.causedBy ? `; upstream=${row.causedBy}` : ""}${outcome.reason ? ` — ${outcome.reason}` : ""}`);
    }
  }
  if (meta.runRecord) {
    const run = meta.runRecord;
    w(`Per-run operation status: ${run.status}.`);
    w("Release qualification requires independent evidence and a signed Stage 14 decision.");
    if (run.identity) {
      w(`Serving build: ${run.identity.build_id ?? "unknown"}. Loaded DEDE: ${run.identity.dede_artifact?.version ?? "unknown"}, distribution SHA-256 ${run.identity.dede_artifact?.distribution_sha256 ?? "unknown"}.`);
      w(`Environment discovery export: ${run.identity.environment_discovery_digest ?? "unknown"}.`);
      w(`Source binding: ${run.identity.source_binding_digest ?? "unavailable"}; DEDE export: ${run.identity.dede_export_digest ?? "unavailable"}.`);
      w(`Selected scope identity: ${run.identity.scope_identity ?? "unavailable"}; policy identity: ${run.identity.policy_identity ?? "unavailable"}; configuration choices digest: ${run.identity.config_identity}.`);
      w(`Observed host: ${run.identity.host_environment.os}/${run.identity.host_environment.architecture}, runtime ${run.identity.host_environment.node_runtime}. These identities describe inputs and observations; they do not constrain dependency or tool versions.`);
    }
    w("Requested scope outcomes (evidence outcome; operation completion):");
    for (const result of run.results) {
      const source = result.source_binding_digest ? `; observed source binding ${result.source_binding_digest}` : "";
      const exportDigest = result.dede_export_digest ? `; DEDE export ${result.dede_export_digest}` : "";
      w(`- ${result.item}: ${result.status}; ${result.completion_status}${source}${exportDigest} — ${result.reason}`);
    }
  }
  w("CDAS is an evidence-driven code reviewer, not an auditor. Nothing in this report is a release authorization, a PASS of the codebase, or a security clearance.");
  w("This report holds whatever CDAS has finished for this codebase so far. A tool that has not run is listed as not run; that is not a result about the code.");
  w("The report is written outside the reviewed codebase; no file is written into the project.");
  w();

  const discovery = Object.values(results).reverse().find(({ rec }) => rec.discovery)?.rec.discovery;
  hr(); w("STAGE 0 DEDE DISCOVERY EVIDENCE"); hr();
  if (!discovery) w("Not recorded in stored results (legacy report or Stage 0 discovery failed before an export was available).");
  else {
    const d = discovery as { status?: string; engine?: string; version?: string; export_path?: string; export_digest?: string; profile_digest?: string; source_binding_digest?: string; scope_identity?: string; policy_identity?: string; coverage?: { status?: string; required?: number; resolved?: number; unresolved?: string[] }; projects?: Array<{ project_id?: string; ecosystem?: string; manifest?: string; languages?: Array<{ value?: string }>; runtime?: Array<{ constraint?: string; path?: string }>; lock?: { status?: string; value?: { path?: string }; reason?: string }; lock_origin?: string; dependencies?: Array<{ name?: string }>; frameworks?: Array<{ value?: string }>; services?: Array<{ name?: string }>; associations?: Array<{ install_project?: { status?: string; value?: string; reason?: string }; files?: Array<{ path?: string; status?: string }> }> }>; unresolved_requirements?: Array<{ id?: string; disposition?: string; reason?: string }>; unassociated_source_files?: string[]; target_platform?: { status?: string; reason?: string }; reason?: string };
    w(`Status: ${d.status ?? "unknown"}; engine: ${d.engine ?? "unknown"}${d.version ? ` ${d.version}` : ""}.`);
    if (d.reason) w(`Reason: ${d.reason}`);
    if (d.export_path) w(`Stored export: ${d.export_path} (SHA-256 ${d.export_digest ?? "not recorded"}).`);
    if (d.profile_digest || d.source_binding_digest || d.scope_identity || d.policy_identity) w(`Identity: profile ${d.profile_digest ?? "unknown"}; source binding ${d.source_binding_digest ?? "unknown"}; scope ${d.scope_identity ?? "unknown"}; policy ${d.policy_identity ?? "unknown"}.`);
    if (d.coverage) w(`Discovery coverage: ${d.coverage.status ?? "unknown"}, ${d.coverage.resolved ?? "?"}/${d.coverage.required ?? "?"} resolved; ${d.coverage.unresolved?.length ?? 0} unresolved.`);
    for (const p of d.projects ?? []) {
      const runtimes = p.runtime?.map(r => `${r.constraint ?? "unknown"}${r.path ? ` (${r.path})` : ""}`).join(", ") || "runtime not declared";
      const lock = p.lock?.status === "available" ? p.lock.value?.path ?? "available" : p.lock?.status === "absent" ? "no lockfile" : `${p.lock?.status ?? "unknown"}${p.lock?.reason ? `: ${p.lock.reason}` : ""}`;
      const associations = p.associations?.flatMap(a => a.files ?? []) ?? [];
      const unassociated = associations.filter(a => a.status !== "associated").length;
      const installProjects = [...new Set((p.associations ?? []).map(a => a.install_project?.status === "available" ? a.install_project.value : null).filter((value): value is string => !!value))];
      const installSummary = installProjects.length ? installProjects.join(", ") : (p.associations ?? []).map(a => a.install_project?.reason).filter(Boolean).join("; ") || "not recorded";
      w(`Project ${p.project_id ?? "unknown"}: ${p.ecosystem ?? "unknown"}, manifest ${p.manifest ?? "unknown"}; languages ${(p.languages ?? []).map(x => x.value).filter(Boolean).join(", ") || "unknown"}; runtime ${runtimes}; lock ${lock} (origin ${p.lock_origin ?? "unknown"}); install project ${installSummary}; dependencies ${(p.dependencies ?? []).length}; frameworks ${(p.frameworks ?? []).map(x => x.value).filter(Boolean).join(", ") || "unknown"}; services ${(p.services ?? []).map(x => x.name).filter(Boolean).join(", ") || "none declared"}; nonexclusive associations ${unassociated}.`);
    }
    if (d.unresolved_requirements?.length) for (const r of d.unresolved_requirements.slice(0, 20)) w(`Unresolved ${r.disposition ?? "requirement"} ${r.id ?? "unknown"}: ${r.reason ?? "reason unavailable"}`);
    if ((d.unresolved_requirements?.length ?? 0) > 20) w(`...and ${(d.unresolved_requirements?.length ?? 0) - 20} more unresolved requirements in the stored Stage 0 result.`);
    const files = d.unassociated_source_files ?? [];
    w(`Unassociated source files: ${files.length}${files.length ? ` (${files.slice(0, 12).join(", ")}${files.length > 12 ? ", …" : ""})` : ""}.`);
    w(`Execution target at discovery: ${d.target_platform?.status ?? "not recorded"}${d.target_platform?.reason ? ` (${d.target_platform.reason})` : ""}. Actual build/test actions and their command evidence are in the stored Stage 15 results below.`);
  }
  if (meta.dedeDiscoveryEvidence) {
    const evidence = meta.dedeDiscoveryEvidence as { dede_export?: { digest?: string | null } };
    if (evidence.dede_export?.digest) w(`DEDE profile export digest: ${evidence.dede_export.digest}.`);
    const data = `${JSON.stringify(meta.dedeDiscoveryEvidence, null, 2)}\n`;
    const sha = createHash("sha256").update(data, "utf8").digest("hex");
    const file = `cdas-report-${name}.details/dede-discovery.json`;
    w(`DEDE Discovery Evidence: ${file} (SHA-256 ${sha}).`);
    if (failed.has("DEDE Discovery Evidence")) w(JSON.stringify(meta.dedeDiscoveryEvidence, null, 2));
    sidecars.push({ tool: "DEDE Discovery Evidence", file, header: null, sha256: sha, text: data });
  }
  w();

  const findings: Finding[] = [];
  for (const [tool, result] of Object.entries(results)) {
    if (result.parsed && (!meta.runId || result.rec.run_id === meta.runId)) collectFindings(result.parsed, tool, findings);
  }

  hr(); w("WHAT NEEDS YOUR ATTENTION"); hr();
  const faults = listTools("ERROR");
  const incompletes = listTools("INCOMPLETE");
  const bySev = new Map<string, number>();
  const seenF = new Set<string>();
  for (const f of findings) { const k = `${f.id}|${f.where}|${f.msg}`; if (seenF.has(k)) continue; seenF.add(k); const sv = (f.status || "UNSPECIFIED").toUpperCase(); bySev.set(sv, (bySev.get(sv) ?? 0) + 1); }
  const findingTools = listTools("COMPLETED_WITH_FINDINGS");
  if (faults.length === 0 && incompletes.length === 0 && findingTools.length === 0 && notRan.length === 0 && count("REFUSED") === 0) w("Nothing: every tool completed and reported no finding.");
  if (faults.length) {
    w(`1. TOOL FAULTS (${faults.length}): a CDAS tool failed. This is a defect in CDAS or its environment, not a result about your code.`);
    for (const t of faults) { w(`   - ${t}: ${state.get(t)!.reason ?? "the tool failed"}`); w("     What to do: read its full answer in Section 5 and the run log (<cache root>/logs); report it as a CDAS defect."); }
  }
  if (incompletes.length) {
    w(`2. INCOMPLETE TOOLS (${incompletes.length}): the tool answered but did not do its whole job, so its answer says nothing about the part it skipped.`);
    for (const t of incompletes) { w(`   - ${t}: ${state.get(t)!.reason ?? "part of the work was not performed"}`); const needs = TOOL_PURPOSE[t]?.needs; w(`     What to do: ${needs ?? "read the reason above and in Section 5, fix what it names, then run the tool again."}`); }
  }
  if (findingTools.length || seenF.size) {
    w(`3. FINDINGS: ${findingTools.length} tool(s) reported findings (${findingTools.join(", ") || "none"}); ${seenF.size} located result(s) are listed with file and line in Section 2.`);
    for (const [sv, c] of [...bySev].sort((a, b) => sevRank(a[0]) - sevRank(b[0]) || a[0].localeCompare(b[0]))) w(`   - ${sv}: ${c}`);
    w("     What to do: review each in Section 2. A finding is evidence for review, not a CDAS fault.");
  }
  if (refusedStandIn.length) w(`   (Not faults: ${refusedStandIn.length} tool(s) refused the stand-in input the run gave them, as they should: ${refusedStandIn.join(", ")}. The run had no real finding, receipt or proof-of-concept to give them, so each one correctly answered that the thing it was asked about does not exist. This is not caused by a missing compiler and says nothing about the code. The reason for each tool is in Section 4.)`);
  if (notRan.length) w(`4. NOT RUN (${notRan.length}): see Section 4 for each tool and why. A tool that did not run says nothing about your code.`);
  w();

  hr(); w(`SECTION 1. THE ${TOOL_NAMES.length} CDAS TOOLS: WHAT RAN AND THE RESULT`); hr();
  for (const t of TOOL_NAMES) {
    const r = results[t];
    if (!r) { const st = state.get(t)!.status; w(`${t.padEnd(36)} ${st === "NOT_RUN" ? "NOT RUN" : `[${st}] no stored result`}`); continue; }
    const status = state.get(t)!.status;
    w(`${t.padEnd(36)} [${status}] ${(status === "ERROR" ? "TOOL ERROR: " : "") + statusOf(r, t)}   (${(r.rec.ms / 1000).toFixed(1)}s)`);
    for (const x of reasonsOf(r.parsed).slice(0, 4)) w(`${" ".repeat(39)}- ${x.length > 300 ? x.slice(0, 300) + " ...(full text in Section 5)" : x}`);
    if ((t === "cdas_build" || t === "cdas_test") && Array.isArray(r.parsed?.commands)) {
      for (const c of r.parsed.commands) w(`${" ".repeat(39)}- cmd: ${c.command} -> ${c.outcome} (exit_code=${c.exit_code})`);
    }
  }
  w();

  const seen = new Map<string, Finding & { tools: Set<string> }>();
  for (const f of findings) {
    const k = `${f.id}|${f.where}|${f.msg}`;
    const hit = seen.get(k);
    if (!hit) seen.set(k, { ...f, tools: new Set([f.tool]) }); else hit.tools.add(f.tool);
  }
  const uniq = [...seen.values()].sort((a, b) => a.id.localeCompare(b.id) || a.where.localeCompare(b.where));
  hr(); w(`SECTION 2. SOURCE-LOCATED RESULTS (${uniq.length} unique; rule/check id + file:line, grouped by id)`); hr();
  w("Each record carries the status its tool reported. A static pattern is evidence for review, not a proven runtime defect.");
  const byId = new Map<string, typeof uniq>();
  for (const f of uniq) { const l = byId.get(f.id); if (l) l.push(f); else byId.set(f.id, [f]); }
  w("Counts by id:");
  for (const [id, fs] of byId) {
    const st: Record<string, number> = {};
    for (const f of fs) st[f.status || "-"] = (st[f.status || "-"] ?? 0) + 1;
    w(`  ${id.padEnd(48)} ${String(fs.length).padStart(5)}   ${Object.entries(st).map(([s, c]) => `${s}=${c}`).join(" ")}`);
  }
  w();
  for (const [id, fs] of byId) {
    hr("-"); w(`${id}  (${fs.length})`); hr("-");
    for (const f of fs) {
      w(`* ${f.where}   [${f.status || "-"}]${f.origin ? ` origin=${f.origin}` : ""}   from: ${[...f.tools].join(", ")}`);
      if (f.msg) w(`    ${f.msg}`);
      if (f.evidence) w(`    evidence: ${f.evidence.replace(/\s+/g, " ").slice(0, 400)}`);
    }
  }
  w();

  hr(); w("SECTION 3. KEY RESULTS PER TOOL"); hr();
  const inv = results.cdas_inventory?.parsed;
  if (inv) {
    w("cdas_inventory");
    w(`  files: ${JSON.stringify(inv.files?.by_language)} total=${inv.files?.total} unclassified=${inv.files?.unclassified}`);
    w(`  projects: ${n(inv.inventory?.projects)}  entry points: ${n(inv.inventory?.entry_points)}  endpoints discovered: ${n(inv.endpoints)}`);
    for (const e of inv.endpoints ?? []) w(`    ${String(e.method ?? e.kind).padEnd(7)} ${String(e.route_path ?? e.path ?? "?").padEnd(45)} ${loc(e.registration ?? e.handler)}  [${e.status}] ${e.framework ?? ""}${e.origin !== "production" ? " origin=" + e.origin : ""}`);
    w(`  webhooks: ${n(inv.webhooks)}  consumers: ${n(inv.consumers)}  graphql operations: ${n(inv.graphql_operations)}`);
    w(`  value candidates: ${n(inv.values?.candidates)}; specification requests: ${n(inv.values?.spec_requests)}`);
    w(`  inventory gate: clean=${inv.gate?.clean}  blockers=${n(inv.gate?.blockers)}`);
    for (const b of inv.gate?.blockers ?? []) w(`    - ${b}`);
    w("  analyses:");
    for (const a of inv.analyses ?? []) w(`    - ${a.analysis_id}: ${a.deferred_to ? "deferred to " + a.deferred_to + ": " : ""}${a.reason}`);
    w();
  }
  const sc = results.cdas_supply_chain_review?.parsed;
  if (sc) {
    const rc = sc.receipt ?? {}; const fnd = rc.scanner_findings ?? {};
    w(`cdas_supply_chain_review: ${sc.status} (${sc.reason})   receipt ${sc.stage11_receipt_id}`);
    w("  scanners:"); for (const s of rc.scanners ?? []) w(`    - ${s.tool}: ${s.outcome}${s.reason_code ? " (" + s.reason_code + ")" : ""} exit=${s.exit_code}`);
    w(`  vulnerabilities (${n(fnd.vulnerabilities)}):`); for (const v of fnd.vulnerabilities ?? []) w(`    - ${v.id} ${v.severity} ${v.ecosystem}:${v.package}@${v.version} (${v.source_tool}; ${v.source}; fixed in ${v.fixed_version ?? "no fixed version published"})`);
    w(`  secrets (${n(fnd.secrets)}):`); for (const v of fnd.secrets ?? []) w(`    - ${JSON.stringify(v)}`);
    w(`  workflow alerts (${n(fnd.workflow_alerts)}):`); for (const v of fnd.workflow_alerts ?? []) w(`    - ${JSON.stringify(v)}`);
    w("  limitations:"); for (const b of rc.limitations ?? []) w(`    - ${b}`);
    w();
  }
  const des = results.cdas_evaluate_design?.parsed?.details?.receipt ?? results.cdas_evaluate_design?.parsed?.details;
  if (des) {
    w(`cdas_evaluate_design: ${results.cdas_evaluate_design?.parsed?.status ?? des.overall_result}  receipt ${des.receipt_id}`);
    for (const g of des.hard_gates?.results ?? []) w(`    - ${g.gate_id}: ${g.status}  ${g.reason}`);
    w();
  }
  for (const t of ["cdas_environment_plan", "cdas_build", "cdas_test", "cdas_trace_dataflow", "cdas_get_attack_graph", "cdas_analyze_python", "cdas_challenge_plan", "cdas_get_context", "cdas_test_transport", "cdas_test_buffer", "cdas_endpoint_coverage", "cdas_test_crash", "cdas_mutate_request", "cdas_test_offline_license"]) {
    const r = results[t];
    if (!r) continue;
    w(`${t}: ${statusOf(r, t)}`);
    for (const x of reasonsOf(r.parsed)) w(`  - ${x}`);
    const environment = r.parsed?.environment_specification;
    if (environment?.profile?.coverage) {
      w(`  Environment discovery: ${environment.profile.coverage.status} (environment requirements only; ${environment.profile.coverage.resolved}/${environment.profile.coverage.required} resolved)`);
      w(`  Environment configuration: ${environment.plan?.environmentId ?? "unavailable"}`);
      for (const limitation of environment.profile.limitations ?? []) w(`      discovery limitation: ${typeof limitation === "string" ? limitation : JSON.stringify(limitation)}`);
    }
    if (environment?.initial) w(`  Initial environment bundle: ${environment.initial}`);
    if (environment?.final) w(`  Observed environment bundle: ${environment.final}`);
    if (r.parsed?.run_manifest) {
      w(`  Complete-run evidence index: ${r.parsed.run_manifest.path} (execution coverage ${r.parsed.run_manifest.complete ? "complete" : "incomplete"}; application verdicts remain separate)`);
      w(`  CDAS interpreted test results: ${JSON.stringify(reportTestInterpretation(r.parsed.run_manifest))}`);
    }
    for (const coverage of r.parsed?.run_manifest?.runtimeCoverage ?? []) {
      w(`  Runtime coverage ${coverage.project}: ${coverage.status}; exported test actions=${coverage.entryPoints}; observed attempts=${coverage.observedAttempts}; completed tests=${coverage.completedTests}; completed verification checks=${coverage.completedChecks ?? "unknown"}`);
    }
    for (const entry of r.parsed?.run_manifest?.environmentProvenance ?? []) {
      const record = entry.value as { requested?: Record<string, any>; source?: Record<string, any>; resolved?: Record<string, any>; observed?: Record<string, any> };
      const requested = record.requested ?? {}, source = record.source ?? {}, resolved = record.resolved ?? {}, observed = record.observed ?? {};
      w(`  DEDE environment provenance (${entry.group}): ${entry.path} (SHA-256 ${entry.digest})`);
      w(`    dependency mode=${requested.dependencySource ?? "not recorded"}; downloads=${requested.downloadPolicy ?? "not recorded"}; download approval requested=${requested.downloadApproval?.approveDownloadRequested ?? "not recorded"}; execution approval=${requested.executionApproval?.authorizationSource ?? "not recorded"} (effective=${requested.executionApproval?.effectiveAuthorization ?? "not recorded"})`);
      const target = entry.platform?.requested as { status?: string; value?: { os?: string; architecture?: string }; reason?: string } | undefined;
      w(`    platform requested=${target?.status === "available" ? `${target.value?.os ?? "?"}/${target.value?.architecture ?? "?"}` : target?.reason ?? target?.status ?? "not recorded"}; observed=${entry.platform?.observed?.map((p: { project: string; os: string; architecture: string }) => `${p.project}:${p.os}/${p.architecture}`).join(", ") || "not observed"}`);
      if (requested.requestedImage) w(`    image requested=${requested.requestedImage.reference ?? "unknown"}@${requested.requestedImage.digest ?? "digest unavailable"}; resolved=${(observed.imageDigests ?? []).join(", ") || "not observed"}`);
      for (const tool of entry.toolSelections ?? []) w(`    tool ${tool.project} ${tool.role}/${tool.tool}: requested=${tool.requested ?? "default/repository"}; selected=${tool.selected ?? "unresolved"}; observed=${tool.observed ?? "not observed"}; verification=${tool.verification}`);
        for (const file of source.repositoryDependencyFiles ?? requested.repositoryDependencyFiles ?? []) w(`    repository dependency file ${file.project}: ${file.file?.status ?? "unknown"}${file.file?.value?.path ? ` ${file.file.value.path} (${file.file.value.digest})` : file.file?.reason ? ` (${file.file.reason})` : ""}; origin=${file.origin ?? "unknown"}`);
        for (const file of resolved.generatedLocks ?? requested.generatedLocks ?? []) w(`    CDAS-generated dependency evidence ${file.lockfile}: SHA-256 ${file.sha256 || "not recorded"}; producer=${file.generated_by ?? "unknown"}`);
      for (const item of resolved.nativeDependencyAcquisitions ?? requested.nativeDependencyAcquisitions ?? []) w(`    native dependency ${item.name ?? item.package ?? "unknown"}: source=${item.source ?? item.tool ?? "not recorded"}; status=${item.status ?? "unknown"}; digest=${item.sha256 ?? item.tree_sha256 ?? "not recorded"}`);
        for (const dependency of (entry.dependencies ?? []).slice(0, 40)) w(`    dependency ${dependency.project} ${dependency.name}: requested=${dependency.requested ?? "not specified"}; resolved=${dependency.resolved ?? "unresolved"}; expected-integrity=${dependency.integrity ?? "unavailable"}; source=${dependency.source ?? "not recorded"}; repository-file=${dependency.dependencyFile ?? "not identified"}${dependency.dependencyFileDigest ? ` (SHA-256 ${dependency.dependencyFileDigest})` : ""}; evidence-origin=${dependency.recordOrigin}; verification=${dependency.verification}`);
      if ((entry.dependencies?.length ?? 0) > 40) w(`    ...${entry.dependencies.length - 40} more dependency records are in the referenced DEDE run manifest.`);
    }
    for (const part of r.parsed?.environment_parts ?? []) {
      w(`  Execution group ${part.group}: ${part.status}${part.reason ? ` — ${part.reason}` : ""}${part.final ? `; bundle ${part.final}` : "; no final bundle"}`);
      const image = part.image_progress;
      w(`    Image selection: ${image?.decision ?? "unknown"}; base=${image?.base_reference ?? "unavailable"}; base digest=${image?.base_digest ?? "unavailable"}; execution digest=${image?.execution_digest ?? "unavailable"}; provisioning=${image?.provisioning ?? "unavailable"}`);
      if (image?.unit_ids?.length) w(`    Units: ${image.unit_ids.join(", ")}`);
      for (const evaluation of image?.catalog_evaluations ?? []) {
        w(`    Catalog ${evaluation.status} [${evaluation.unit_ids.join(", ")}]: ${evaluation.reference ?? evaluation.reasons.join("; ")}`);
      }
      for (const probe of image?.capability_probes ?? []) w(`    Capability ${probe.component}: ${probe.status}; expected=${probe.expected}; observed=${probe.actual ?? "unavailable"}`);
    }
    if (t === "cdas_environment_plan") {
      for (const u of r.parsed?.resolution?.units ?? []) {
        w(`  * unit ${u.id} (${u.ecosystem}) resolution=${u.status ?? "unknown"}; dependency evidence=${u.dependencies?.status ?? "unknown"}`);
        for (const lim of u.limitations ?? []) w(`      limitation: ${lim}`);
      }
    }
    if (t === "cdas_build" || t === "cdas_test") {
      if (r.parsed?.recipe_hash) w(`  recipe_hash: ${r.parsed.recipe_hash}`);
      if (r.parsed?.image_digest) w(`  image_digest: ${r.parsed.image_digest}`);
      for (const configuration of r.parsed?.cmake_configurations ?? []) {
        w(`  CMake configuration [${configuration.unit_ids.join(", ")}]: ${configuration.status}${configuration.reason ? ` — ${configuration.reason}` : ""}.`);
        for (const variant of configuration.configurations ?? []) for (const target of variant.targets) {
          w(`    ${variant.name || "default configuration"} / ${target.name}: ${target.sources.map((source: any) => `${source.path} [${source.ownership}]`).join(", ")}`);
        }
        for (const capability of configuration.native_capabilities ?? []) w(`    Native capability ${capability.name}: ${capability.status} (${capability.manifest}).`);
        const compilation = configuration.compilation;
        if (compilation) {
          w(`    Compile context: ${compilation.status}; ${compilation.paths.length} bound translation unit(s).`);
          for (const gap of compilation.uncovered ?? []) w(`    Uncovered translation unit ${gap.path}: ${gap.reason}.`);
          if (compilation.semantic) w(`    C++ semantic coverage: ${compilation.semantic.status}; ${compilation.semantic.processed.length}/${compilation.paths.length} processed; analyzer=${compilation.semantic.analyzer ?? "unavailable"}.`);
        }
      }
      const syntax = r.parsed?.static_review;
      if (syntax) {
        w(`  C++ syntax coverage: ${syntax.summary?.parsed ?? "unknown"}/${syntax.summary?.files ?? "unknown"} files parsed. Analyzer: ${syntax.method}.`);
        for (const gap of syntax.not_performed ?? []) w(`    ${gap}`);
      }
      for (const d of r.parsed?.follow_up_directions ?? []) w(`  follow_up_direction: ${d}`);
      for (const note of r.parsed?.dependency_notes ?? []) w(`  note: ${note}`);
      for (const c of r.parsed?.commands ?? []) {
        w(`  * ${c.purpose ?? "unknown purpose"} command: ${c.command} -> ${c.outcome} (exit_code=${c.exit_code})`);
        for (const ol of String(c.stdout || "").trim().split(/\r?\n/).filter(Boolean).slice(-12)) w(`      stdout: ${ol}`);
        for (const el of String(c.stderr || "").trim().split(/\r?\n/).filter(Boolean).slice(-8)) w(`      stderr: ${el}`);
      }
    }
    if (t === "cdas_analyze_python") {
      for (const coverage of r.parsed?.coverage ?? []) {
        w(`  Python ${coverage.type}: ${coverage.processed_units}/${coverage.eligible_units} source files processed; analyzer=${coverage.analyzer?.method ?? coverage.analyzer?.grammar ?? "unavailable"}`);
        for (const gap of (coverage.uncovered ?? []).slice(0, 20)) w(`    ${gap.path}: ${gap.reason}`);
      }
      for (const observation of (r.parsed?.semantic_observations?.forwarding ?? []).filter((observation: any) => observation.through?.length).slice(0, 20)) {
        w(`    ${observation.function.path}:${observation.function.line} ${observation.function.symbol} forwards ${observation.parameter} through ${observation.through.map((step: any) => `${step.path}:${step.line} ${step.symbol}`).join(" → ")}.`);
      }
    }
    if (t === "cdas_trace_dataflow") {
      for (const analysis of r.parsed?.dataflow?.analyses ?? []) w(`  ${analysis.analysis_id}: ${analysis.status}; ${analysis.units?.length ?? "unknown"} listed unit(s). ${analysis.reason}`);
      // Counts for every group, one line per production flow. Compiled-output, fixture and test flows are labelled and counted here; every flow, with all its detail, is in the sidecar named in Section 5.
      const flows: any[] = r.parsed?.dataflow?.flows ?? r.parsed?.flows ?? [];
      const tally = (list: any[], pick: (f: any) => unknown): string => {
        const c = new Map<string, number>();
        for (const f of list) { const k = String(pick(f) ?? "unknown"); c.set(k, (c.get(k) ?? 0) + 1); }
        return [...c].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([k, v]) => `${k}=${v}`).join(", ") || "none";
      };
      const sinkPath = (f: any): string => (typeof f?.sink?.location?.path === "string" ? f.sink.location.path : "");
      const groups = new Map<PathOrigin, any[]>();
      for (const f of flows) { const o = pathOrigin(sinkPath(f)); const g = groups.get(o); if (g) g.push(f); else groups.set(o, [f]); }
      const order: PathOrigin[] = ["production", "compiled-output", "fixture", "test", "other"];
      w(`  ${flows.length} flow(s). By path origin: ${order.filter((o) => groups.has(o)).map((o) => `${o}=${groups.get(o)!.length}`).join(", ") || "none"}.`);
      w(`  By sink category: ${tally(flows, (f) => f.sink?.category)}. By the tool's own origin class: ${tally(flows, (f) => f.origin_class)}.`);
      const sourceStems = new Set(flows.filter((f) => pathOrigin(sinkPath(f)) !== "compiled-output").map((f) => sourceStem(sinkPath(f))));
      for (const o of ["compiled-output", "fixture", "test"] as const) {
        const g = groups.get(o);
        if (!g) continue;
        const files = new Set(g.map(sinkPath));
        const twin = o === "compiled-output" ? `; ${g.filter((f) => sourceStems.has(sourceStem(sinkPath(f)))).length} of them are in a file whose src/ twin also has flows` : "";
        w(`  ${o}: ${g.length} flow(s) in ${files.size} file(s)${twin}. Labelled and counted, not listed individually here; every one is in the sidecar.`);
      }
      const listed = [...(groups.get("production") ?? []), ...(groups.get("other") ?? [])];
      w(`  Production flows (${listed.length}), one per line (full detail for each is in the sidecar):`);
      for (const f of listed) {
        const l = f.sink?.location;
        const where = typeof l?.path === "string" ? `${l.path}:${l.line}:${l.column}` : "(no location)";
        const origins = (f.origins ?? []).map((x: any) => `${x.kind}/${x.reachability}/guard=${x.guard?.verdict}`).join(", ");
        w(`    ${f.flow_id}  ${f.sink?.category} ${f.sink?.callee} at ${where}  [${f.origin_class}; envelope ${f.envelope?.status}]${origins ? `  origins: ${origins}` : ""}`);
      }
      w(`  Every flow is in the sidecar file named under ${t} in Section 5 (cdas-report-${name}.details/${t}.txt).`);
    }
  }
  w();

  hr(); w("SECTION 4. TOOLS NOT RUN FOR THIS CODEBASE"); hr();
  w("Each tool below did not produce a result for this codebase. For every one: what it checks, why it did not run, and what is needed to run it.");
  w("A tool is listed here only if the end-to-end run did not run it. Nothing here is a result about the code.");
  w();
  const probed = sweep.filter((e) => e.probe && e.invoked === undefined);
  if (probed.length) {
    w("Tools the end-to-end run called with stand-in inputs (the code cannot supply a real finding, receipt or signature). The tool's own answer is its result in Section 5; a refusal of a stand-in input is not a finding about the code:");
    for (const e of probed) w(`  - ${e.tool}: ${e.probe}${e.headline ? ` -> ${e.headline}` : ""}`);
    w();
  }
  const noResult = notRan;
  if (noResult.length === 0) w("(none)");
  for (const t of noResult) {
    const p = TOOL_PURPOSE[t];
    const s = sweepBy.get(t);
    w(`${t}`);
    w(`  What it checks: ${p?.what ?? "no plain description is recorded for this tool"}`);
    if (s?.status === "ERROR") w(`  Why no result: the end-to-end run called it and it failed${s.reason ? `: ${s.reason}` : ""}. This is a defect to fix, not a skip.`);
    else if (s?.reason) w(`  Why it did not run: ${s.reason}`);
    else if (sweep.length === 0) w("  Why it did not run: no end-to-end run (cdas_test) has been recorded for this codebase yet, so nothing has called it.");
    else w("  Why it did not run: the end-to-end run did not record this tool. This is a gap in CDAS, not a decision.");
    if (p?.needs) w(`  To run it: ${p.needs}`);
  }
  w();

  hr(); w("SECTION 5. FULL RESULTS OF EVERY TOOL THAT RAN (every field, as returned)"); hr();
  w("Each tool's full result is in its own file in the folder named under it (next to this report). Nothing is left out: the index gives the file, its size and its SHA-256.");
  w();
  const firstWith = new Map<string, string>();
  for (const t of TOOL_NAMES) {
    const r = results[t];
    if (!r) continue;
    const lines: string[] = [];
    if (r.parsed === null) lines.push(r.rec.text); else render((s = "") => { lines.push(s); }, r.parsed);
    const body = lines.join("\n");
    const sha = createHash("sha256").update(body, "utf8").digest("hex");
    const dupOf = firstWith.get(sha);
    if (dupOf === undefined) firstWith.set(sha, t);
    const file = `cdas-report-${name}.details/${t}.txt`;
    const header = `# sha256 ${sha}${dupOf !== undefined ? ` identical-to ${dupOf}` : ""}`;
    sidecars.push({ tool: t, file, header, sha256: sha, text: `${header}\n${dupOf !== undefined ? `identical to ${dupOf} sidecar (sha256 ${sha})` : body}\n` });
    hr("#"); w(`${t}   args=${JSON.stringify(r.rec.args)}   ${r.rec.ms}ms${r.rec.isError ? "   isError=true" : ""}`); hr("#");
    if (failed.has(t)) w("sidecar: NOT WRITTEN (the write failed, see the run log; the full result follows here)"); else w(`sidecar: ${file}`);
    w(`lines: ${body.split("\n").length}   bytes: ${Buffer.byteLength(body, "utf8")}`);
    w(`sha256: ${sha}`);
    if (dupOf !== undefined) w(`identical to ${dupOf} (same sha256)`);
    if (failed.has(t)) w(body);
    w();
  }
  return { main: W.join("\n") + "\n", sidecars };
}

/** A file-name-safe version of the project folder name. */
export function reportName(root: string): string {
  const base = root.replace(/[\\/]+$/, "").split(/[\\/]/).pop() ?? "project";
  return base.replace(/[^A-Za-z0-9._-]+/g, "_") || "project";
}

