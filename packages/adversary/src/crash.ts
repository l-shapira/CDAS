import type { ExitEvidence } from "./driver.js";

/**
 * Stage 9d crash taxonomy (doc CRASH-001..018) and the crash-evidence classifier (R4).
 *
 * The classifier turns observed signals into descriptive labels. It has NO verdict authority: its record carries no verdict, case
 * verdicts are computed by the oracles from the observation alone, and a label never changes one. Corroboration rules:
 * - an exit code or a signal alone never establishes a cause: it yields only CRASH-002 (the process terminated) or an INDICATIVE label;
 * - a cause is CORROBORATED only by two independent signals (e.g. the exit plus the cgroup oom_kill counter, or plus a runtime stderr
 *   signature); stderr is used for labels only, never for a verdict;
 * - readiness latency alone never establishes a liveness failure: starvation is INDICATIVE unless liveness loss was also observed;
 * - an unanswered readiness re-check of a running process is READINESS_UNANSWERED, never LIVENESS_LOST (that needs a confirmed exit or a
 *   5xx re-check where the instance answered non-5xx at startup);
 * - a kill by CDAS (an injected crash point) is not a crash of the target and gets no label.
 * CRASH-012..018 are restart-replay case families, never classifier labels.
 */
export const CRASH_EVIDENCE_SCHEMA = "cdas.crash_evidence.v1" as const;

export const CRASH_TAXONOMY = {
  "CRASH-001": "Unhandled exception",
  "CRASH-002": "Process termination",
  "CRASH-003": "Out-of-memory",
  "CRASH-004": "Stack exhaustion",
  "CRASH-005": "CPU exhaustion",
  "CRASH-006": "Thread/event-loop starvation",
  "CRASH-007": "Connection/resource exhaustion",
  "CRASH-008": "Parser/deserializer crash",
  "CRASH-009": "Regex/resource exhaustion",
  "CRASH-010": "Native/interop fault",
  "CRASH-011": "Crash-loop on repeated input",
  "CRASH-012": "Recovery-state corruption",
  "CRASH-013": "Credential/token reuse after restart",
  "CRASH-014": "Idempotency loss after restart",
  "CRASH-015": "Authorization-state loss after restart",
  "CRASH-016": "Duplicate side effect after crash/retry",
  "CRASH-017": "Webhook replay after crash",
  "CRASH-018": "Partial transaction recovery failure",
} as const;
export type CrashId = keyof typeof CRASH_TAXONOMY;
/** The labels the classifier can emit (CRASH-012..018 are case families of the restart-replay sequence). */
export const CLASSIFIER_LABELS: readonly CrashId[] = ["CRASH-001", "CRASH-002", "CRASH-003", "CRASH-004", "CRASH-005", "CRASH-006", "CRASH-007", "CRASH-008", "CRASH-009", "CRASH-010", "CRASH-011"];

/** The CDAS input class that produced the request (the generator), when known. */
export type CrashGenerator =
  | "redos" | "prototype_pollution" | "huge_array" | "numeric" | "connection_exhaustion" | "event_loop" | "crash_loop"
  | "deep_nesting" | "oversized" | "malformed";
const PARSER_GENERATORS: ReadonlySet<CrashGenerator> = new Set(["huge_array", "numeric", "deep_nesting", "oversized", "malformed", "prototype_pollution"]);
const FAULT_SIGNALS: ReadonlySet<string> = new Set(["SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT"]);

export interface CrashObservation {
  /** The target instance's exit, if one was observed for this case (driver ExitEvidence). */
  exit: ExitEvidence | null;
  generator: CrashGenerator | null;
  /** The judged request: transport error (e.g. TIMEOUT) and status. */
  request: { error: string | null; status: number | null } | null;
  /** Readiness re-check after (or during) the case; latency_ms is a signal only. */
  liveness: {
    checked: boolean; live_after: boolean | null; latency_ms: number | null; request_timeout_ms: number;
    /** The process had exited on its own by the re-check (confirmed), the re-check's status, and the instance's startup readiness status. */
    exited?: boolean | null; live_status?: number | null; ready_status?: number | null;
  };
  /** Crash-loop: how many times the same input was sent and how many of those sends ended with a target exit not caused by CDAS. */
  repeats?: { attempts: number; exits: number } | undefined;
}

export type LabelStrength = "OBSERVED" | "CORROBORATED" | "INDICATIVE";
export interface CrashLabel { id: CrashId; title: string; strength: LabelStrength; signals: string[] }

export interface CrashEvidenceRecord {
  schema: typeof CRASH_EVIDENCE_SCHEMA;
  /** Observed signals, sorted (deterministic tokens). */
  signals: string[];
  labels: CrashLabel[];
  /** Always NONE: labels describe evidence and never decide or change a verdict. */
  verdict_authority: "NONE";
  notes: string[];
}

const V8_HEAP = /JavaScript heap out of memory|Reached heap limit|Allocation failed - JavaScript heap/;
const STACK_OVERFLOW = /Maximum call stack size exceeded/;
const STACK_FRAME = /^\s+at .+:\d+:\d+\)?\s*$/m;
const ERROR_HEAD = /^(?:Uncaught )?[A-Za-z]*Error\b|\[UnhandledPromiseRejection|^node:internal\/process\/promises/m;
const PARSE_ERROR = /SyntaxError: .*JSON|Unexpected token .* in JSON|is not valid JSON|Unexpected end of JSON input/;

export function crashSignals(o: CrashObservation): string[] {
  const s = new Set<string>();
  const e = o.exit;
  if (e !== null) {
    const err = [e.stderr_tail, ...e.stderr_markers].join("\n");
    s.add(e.killed_by_cdas ? "CDAS_KILL" : "EXIT_OBSERVED");
    if (e.exit_code !== null) s.add(`EXIT_CODE:${e.exit_code}`);
    if (e.signal !== null) s.add(`SIGNAL:${e.signal}`);
    if (e.oom_kill_delta === null) s.add("OOM_COUNTER_UNAVAILABLE");
    else if (e.oom_kill_delta > 0) s.add(`OOM_KILL_COUNTER:+${e.oom_kill_delta}`);
    if (V8_HEAP.test(err)) s.add("STDERR_V8_HEAP_LIMIT");
    if (STACK_OVERFLOW.test(err)) s.add("STDERR_STACK_OVERFLOW");
    if (STACK_FRAME.test(e.stderr_tail) && ERROR_HEAD.test(err)) s.add("STDERR_UNCAUGHT_STACK");
    if (PARSE_ERROR.test(err)) s.add("STDERR_PARSE_ERROR");
  }
  if (o.generator !== null) s.add(`GENERATOR:${o.generator}`);
  if (o.request?.error === "TIMEOUT") s.add("REQUEST_TIMEOUT");
  const l = o.liveness;
  // Step 5 checkpoint (readiness reconciliation): liveness is lost only on independent evidence (a confirmed exit not caused by CDAS, or a
  // 5xx re-check where the instance answered non-5xx at startup); an unanswered re-check of a running process is READINESS_UNANSWERED.
  const cdas = e !== null && e.killed_by_cdas;
  const unhealthy = l.live_after === true && (l.live_status ?? null) !== null && l.live_status! >= 500 && (l.ready_status ?? null) !== null && l.ready_status! < 500;
  if (l.checked && l.live_after === false && !cdas) s.add(l.exited === true ? "LIVENESS_LOST" : "READINESS_UNANSWERED");
  if (l.checked && unhealthy && !cdas) { s.add("LIVENESS_LOST"); s.add("READINESS_UNHEALTHY"); }
  if (l.checked && l.live_after === true && !unhealthy) s.add("LIVENESS_OK");
  if (l.latency_ms !== null && l.latency_ms >= l.request_timeout_ms) s.add("READINESS_LATENCY_EXCEEDED");
  if (o.repeats !== undefined) s.add(`REPEAT_EXITS:${o.repeats.exits}/${o.repeats.attempts}`);
  return [...s].sort();
}

/** Deterministic: the same observation always gives the same record. Never returns a verdict. */
export function classifyCrash(o: CrashObservation): CrashEvidenceRecord {
  const signals = crashSignals(o);
  const has = (t: string): boolean => signals.includes(t);
  const pick = (re: RegExp): string[] => signals.filter((t) => re.test(t));
  const labels: CrashLabel[] = [];
  const notes: string[] = [];
  const add = (id: CrashId, strength: LabelStrength, sig: string[]): void => { labels.push({ id, title: CRASH_TAXONOMY[id], strength, signals: [...sig].sort() }); };
  const e = o.exit;
  const exited = has("EXIT_OBSERVED");
  if (e !== null && e.killed_by_cdas) notes.push("CDAS_KILL: the exit was an injected crash point (SIGKILL by CDAS), not a crash of the target; no label");
  const exitSig = pick(/^(EXIT_OBSERVED|EXIT_CODE:|SIGNAL:)/);

  if (exited) {
    add("CRASH-002", "OBSERVED", exitSig);
    let causeFound = false;
    const oom = pick(/^OOM_KILL_COUNTER:/);
    if (oom.length > 0 || has("STDERR_V8_HEAP_LIMIT")) {
      add("CRASH-003", "CORROBORATED", [...exitSig, ...oom, ...(has("STDERR_V8_HEAP_LIMIT") ? ["STDERR_V8_HEAP_LIMIT"] : [])]);
      causeFound = true;
    } else if (e!.signal === "SIGKILL" || e!.exit_code === 137) {
      notes.push(`SIGKILL without an oom_kill counter increment${has("OOM_COUNTER_UNAVAILABLE") ? " (counter unavailable)" : ""}: out-of-memory is not established`);
    }
    if (has("STDERR_STACK_OVERFLOW")) { add("CRASH-004", "CORROBORATED", [...exitSig, "STDERR_STACK_OVERFLOW"]); causeFound = true; }
    if (has("STDERR_UNCAUGHT_STACK") && !has("STDERR_STACK_OVERFLOW") && e!.exit_code !== 0) { add("CRASH-001", "CORROBORATED", [...exitSig, "STDERR_UNCAUGHT_STACK"]); causeFound = true; }
    if (e!.signal !== null && FAULT_SIGNALS.has(e!.signal) && !has("STDERR_V8_HEAP_LIMIT")) {
      add("CRASH-010", "INDICATIVE", exitSig);
      notes.push(`${e!.signal} alone indicates a native fault but does not establish it`);
    }
    if (o.generator !== null && PARSER_GENERATORS.has(o.generator)) {
      const parseSig = pick(/^(STDERR_PARSE_ERROR|STDERR_UNCAUGHT_STACK|STDERR_STACK_OVERFLOW)$/);
      add("CRASH-008", parseSig.length > 0 ? "CORROBORATED" : "INDICATIVE", [...exitSig, `GENERATOR:${o.generator}`, ...parseSig]);
    }
    if (!causeFound) notes.push("an exit code alone does not establish a crash cause: only CRASH-002 (process termination) is recorded");
  }

  const hung = has("REQUEST_TIMEOUT") || has("READINESS_LATENCY_EXCEEDED");
  const lost = has("LIVENESS_LOST");
  const unanswered = has("READINESS_UNANSWERED");
  const hangSig = pick(/^(REQUEST_TIMEOUT|READINESS_LATENCY_EXCEEDED|LIVENESS_LOST|READINESS_UNHEALTHY|READINESS_UNANSWERED)$/);
  if (o.generator === "redos" && (hung || exited)) add("CRASH-009", lost || exited ? "CORROBORATED" : "INDICATIVE", [...hangSig, ...(exited ? exitSig : []), "GENERATOR:redos"]);
  if ((o.generator === "event_loop" || o.generator === "redos") && has("READINESS_LATENCY_EXCEEDED")) {
    add("CRASH-006", lost ? "CORROBORATED" : "INDICATIVE", [...hangSig, `GENERATOR:${o.generator}`]);
    if (!lost) notes.push(`readiness latency${unanswered ? " and an unanswered readiness re-check" : ""} alone does not establish a liveness failure: CRASH-006 is INDICATIVE`);
  }
  if (o.generator === "connection_exhaustion" && (hung || lost || unanswered)) add("CRASH-007", lost ? "CORROBORATED" : "INDICATIVE", [...hangSig, "GENERATOR:connection_exhaustion"]);
  // CPU exhaustion is not measured directly: a hang with lost liveness only indicates it, and a more specific generator label wins.
  if (!exited && hung && (lost || unanswered) && !(o.generator === "connection_exhaustion" || o.generator === "event_loop" || o.generator === "redos")) add("CRASH-005", "INDICATIVE", hangSig);
  if (o.repeats !== undefined && o.repeats.attempts >= 2 && o.repeats.exits >= 2) add("CRASH-011", "CORROBORATED", pick(/^(REPEAT_EXITS:|GENERATOR:)/));

  labels.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { schema: CRASH_EVIDENCE_SCHEMA, signals, labels, verdict_authority: "NONE", notes };
}
