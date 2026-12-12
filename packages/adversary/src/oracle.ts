import { createHash } from "node:crypto";
import { canonicalJson, logSwallowed } from "@cdas/core";
import { compareDecimal } from "@cdas/findings";
import type { DeclaredRequest } from "./config.js";
import { decimalText, getAt, type CrossScopePlan, type Expectation, type HeadersShow, type PlannedCase } from "./mutate.js";
import type { DuringPolls, RepeatRecord, TransportObservation } from "./driver.js";
import type { CrashEvidenceRecord } from "./crash.js";
import { detectLeaks, type LeakFinding } from "./leak.js";
import type { RecoveryEvidence } from "./recovery.js";
import type { Verdict } from "./vocab.js";

/**
 * Deterministic oracles. A verdict is a function of the observed HTTP status, the response body, and the declared
 * state probes taken immediately before and after the judged request. Rules that are deliberately NOT used as proof:
 *  - a status code alone never proves the absence of a side effect (4xx without a state probe on a write is INCONCLUSIVE);
 *  - a 2xx alone never proves an access-control failure (needs a protected value in the response or a state change).
 */

export interface StepObservation {
  status: number | null;
  /** Body text, possibly truncated by the driver. */
  body: string;
  body_bytes: number;
  truncated: boolean;
  error: string | null;
  /** The target process was not running when the step finished (it crashed or was killed). */
  target_exited: boolean;
  /** Stage 8D RESOURCE: the target answered a readiness re-check after the step (null: no re-check was made). */
  live_after?: boolean | null;
  /** Stage 9d: the readiness re-check's status (null: no answer; absent: not reported). */
  live_status?: number | null;
  /** Stage 9d: the process had exited on its own (not by CDAS) by the time of the re-check: independently confirmed. */
  live_exited?: boolean;
  /** Stage 9d: the status this target instance answered at its startup readiness poll. */
  ready_status?: number | null;
}

/**
 * Stage 9d readiness reconciliation (Step 5 checkpoint, item 1): what a readiness re-check establishes.
 * CONFIRMED_EXIT and UNHEALTHY are independent evidence of lost liveness; UNANSWERED (the process still running) establishes nothing;
 * UNHEALTHY_NOT_DISTINGUISHABLE (5xx now and 5xx at startup) and NOT_MADE are missing evidence. Only ANSWERED allows a PASS.
 */
export type ReadinessReading = "ANSWERED" | "CONFIRMED_EXIT" | "UNHEALTHY" | "UNHEALTHY_NOT_DISTINGUISHABLE" | "UNANSWERED" | "NOT_MADE";
export function readinessReading(o: StepObservation): ReadinessReading {
  const live = o.live_after ?? null;
  if (live === null) return "NOT_MADE";
  if (!live) return o.live_exited === true ? "CONFIRMED_EXIT" : "UNANSWERED";
  const s = o.live_status ?? null;
  if (s === null || s < 500) return "ANSWERED";
  const r = o.ready_status ?? null;
  return r !== null && r < 500 ? "UNHEALTHY" : "UNHEALTHY_NOT_DISTINGUISHABLE";
}
export interface ReadinessEvidence { reading: ReadinessReading; live_status: number | null; ready_status: number | null; live_exited: boolean | null }
const readinessEvidence = (o: StepObservation): ReadinessEvidence =>
  ({ reading: readinessReading(o), live_status: o.live_status ?? null, ready_status: o.ready_status ?? null, live_exited: o.live_exited ?? null });

export interface OracleInput {
  expectation: Expectation;
  family: string;
  request: Pick<DeclaredRequest, "effect" | "expect_status" | "protected_values"> & { allowed: string[] };
  principal: string;
  observation: StepObservation | null;
  /** Normalized state hash per declared probe before and after the judged step; null when not probed. */
  state_before: string | null;
  state_after: string | null;
  /**
   * Step 5 checkpoint item 7: state probes ARE declared for this case but a reading before or after the judged step was unusable (not
   * executed, no response, a non-2xx answer); names each one. Absent when no probe is declared or every reading is usable. Wording only:
   * it never changes a verdict.
   */
  state_unavailable?: string | undefined;
  baseline_ok: boolean;
  target_started: boolean;
  error_code_pointer: string | undefined;
  /** For sequence cases that must complete: every earlier step succeeded. */
  prior_steps_ok: boolean;
  /** Stage 8D: protected values of a swapped-in object; they must not appear in the response to ANY principal. */
  extra_protected?: readonly string[] | undefined;
  /** Stage 8D DEPENDENCY: the declared degraded statuses. */
  degraded_status?: readonly number[] | undefined;
  /** Stage 9a APPROVAL: every step of the case in order (null: not executed); crashes and 5xx anywhere fail the case. */
  all_steps?: readonly (StepObservation | null)[] | undefined;
  /** Stage 9a APPROVAL view: declared pointers and the amount the view must show. */
  view_check?: PlannedCase["view_check"] | undefined;
  /**
   * Stage 9a TOKEN and CREDENTIAL control: the judged request with the declared credential removed (for CREDENTIAL `removed`, strip_all:
   * with every principal-declared header and the Cookie header removed). null: not executed or not observed.
   * undefined: the case declares no control.
   */
  control?: StepObservation | null | undefined;
  /** Stage 9a TOKEN: a reuse case (after a declared revocation, or a single-use credential's second use). */
  reuse?: boolean | undefined;
  /** CREDENTIAL `removed`: the control is the strip-all request (an acceptance of both means nothing authenticates the request). */
  strip_all?: boolean | undefined;
  /** Stage 9b: every earlier step must have succeeded (else INCONCLUSIVE: the judged step tests nothing). */
  prior_required?: boolean | undefined;
  /** Stage 9b MUST_REJECT acceptance rule (see PlannedCase.accept_rule) and the FAIL reason code of an accepted step. */
  accept_rule?: "identity" | "control" | undefined;
  fail_code?: string | undefined;
  /** Stage 9b CROSS_SCOPE_DISTINCT: the declared cross-scope observation (undefined: none declared). */
  cross_scope?: CrossScopeObservation | undefined;
  /** Stage 9c STATE_EQUALS: the declared probe after the judged step (unreadable: why; mismatches: declared pointers that differ). */
  state_equals?: { unreadable: string | null; mismatches: string[] } | undefined;
  /** Stage 9c TLS_REFUSED: requests the TLS dependency stub received during the judged step and during the valid-certificate control (null: not reported). */
  stub_hits?: { judged: number | null; control: number | null } | undefined;
  /** Stage 9c HEADERS_SHOW: what the judged response must show, and what the driver observed (null: not observed). */
  headers_show?: HeadersShow | undefined;
  transport?: TransportObservation | null | undefined;
  /** Stage 9c BUFFER OOB (decision B5c): the planted sentinel, the prime step and the unmodified control (null: not executed). */
  oob?: { sentinel: string; prime: StepObservation | null; control: StepObservation | null } | undefined;
  /** Stage 9d CRASH: the judged step's in-flight readiness polls and crash loop; pollution cases add the reference and follow-ups. */
  crash_case?: CrashCaseObservation | undefined;
}

/**
 * Stage 9d CRASH case observation (no classifier output: labels are attached after the verdict by attachCrashEvidence). `during` /
 * `repeat` null: the driver did not report them. Pollution: the reference step, the follow-ups after it and after the judged step
 * (null: not executed).
 */
export interface CrashCaseObservation {
  during: DuringPolls | null;
  repeat: RepeatRecord | null;
  live_ms: number | null;
  pollution?: { sentinel: string; ref: StepObservation | null; ref_follow: (StepObservation | null)[]; follow: (StepObservation | null)[] } | undefined;
}
export interface CrashCaseEvidence {
  during: DuringPolls | null;
  repeat: RepeatRecord | null;
  live_ms: number | null;
  pollution?: { ref_status: number | null; ref_follow_statuses: (number | null)[]; follow_statuses: (number | null)[]; in_ref_follow: boolean; in_follow: boolean; stored_copy: boolean };
}

/** Stage 9c STATE_EQUALS: compares the declared pointers of a probe response with the declared values (canonical JSON equality). */
export function stateEqualsObservation(probe: { status: number | null; body: string; truncated: boolean } | undefined, equals: readonly { pointer: string; value: unknown }[]): { unreadable: string | null; mismatches: string[] } {
  if (probe === undefined) return { unreadable: "the probe was not executed", mismatches: [] };
  if (probe.status === null || probe.status < 200 || probe.status > 299) return { unreadable: `the probe answered ${probe.status ?? "nothing"}`, mismatches: [] };
  if (probe.truncated) return { unreadable: "the probe response was truncated", mismatches: [] };
  let body: unknown;
  try { body = JSON.parse(probe.body) as unknown; } catch (e) { logSwallowed("oracle.state_equals_observation_failed", e, {}, "INFO");  return { unreadable: "the probe response is not JSON", mismatches: [] }; }
  const mismatches: string[] = [];
  for (const e of equals) {
    const g = getAt(body, e.pointer);
    if (!g.found) mismatches.push(`${e.pointer} is absent (declared ${JSON.stringify(e.value)})`);
    else if (canonicalJson(g.value) !== canonicalJson(e.value)) mismatches.push(`${e.pointer} is ${JSON.stringify(g.value).slice(0, 100)} (declared ${JSON.stringify(e.value)})`);
  }
  return { unreadable: null, mismatches };
}

/**
 * Stage 9b CROSS_SCOPE_DISTINCT: what the declared probe showed before and after the other principal's request. `first_*` count the
 * records holding the unique value in the first principal's scope (with `scope_pointer`; without it every matching item, the probe being
 * declared first_scope), `other_*` those in the other principal's scope (null without `scope_pointer`). `altered` lists the declared
 * record pointers whose value was present in the first record before the request and changed or disappeared after it.
 * `missing_pointers` lists the declared record pointers absent from the first record BEFORE the request: its integrity is then not
 * observable, so no PASS (fail closed). `unreadable`: why the probe could not be read (null: readable).
 */
export interface CrossScopeObservation {
  coverage: "all_scopes" | "first_scope";
  probe: string;
  unreadable: string | null;
  first_before: number;
  first_after: number;
  other_before: number | null;
  other_after: number | null;
  count_before: number;
  count_after: number;
  altered: string[];
  missing_pointers: string[];
}

/** Stage 9b RACE evidence: per round the members' statuses and synchronization modes, the post-state and invariant violations. */
export interface RaceEvidence {
  members: number;
  rounds: { round: number; statuses: (number | null)[]; sync: ("last_byte" | "barrier" | null)[]; successes: number; state_sha256: string | null; invariant_violations: string[] }[];
  serial_states: (string | null)[];
  serial_repeat_state: string | null;
}

export interface OracleOutcome {
  verdict: Verdict;
  reasons: string[];
  evidence: {
    status: number | null;
    body_sha256: string | null;
    body_bytes: number | null;
    truncated: boolean;
    protected_value_matches: number;
    state_before_sha256: string | null;
    state_after_sha256: string | null;
    error_code: string | null;
    target_exited: boolean;
    transport_error: string | null;
    /** Stage 8D: readiness re-check after a RESOURCE case (null: not made). */
    live_after: boolean | null;
    /** Stage 9d: what the readiness re-check established (BUFFER and CRASH cases whose target did not exit during the step). */
    readiness?: ReadinessEvidence;
    /** Stage 9a TOKEN: status of the control step (the request without the declared credential); present only when the case has a control. */
    control_status?: number | null;
    /** Stage 9b RACE: the parallel rounds and the serial reference (present only on RACE cases). */
    race?: RaceEvidence;
    /** Stage 9b CROSS_SCOPE_DISTINCT: the declared cross-scope observation (present only when declared). */
    cross_scope?: CrossScopeObservation;
    /** Stage 9c TLS_REFUSED: requests the TLS stub received during the judged step and the control (present only on such cases). */
    stub_hits?: { judged: number | null; control: number | null };
    /** Stage 9c HEADERS_SHOW: HSTS text, Location scheme and cookie attributes (never a cookie value; present only on such cases). */
    transport?: TransportObservation | null;
    /** Stage 9c BUFFER: where the planted sentinel was seen (present only on cases with a prime step). */
    oob?: { prime_status: number | null; in_judged: boolean; in_control: boolean | null };
    /** Stage 9d CRASH: in-flight readiness polls, crash loop, pollution follow-ups (present only on CRASH cases). */
    crash_case?: CrashCaseEvidence;
    /** Stage 9d: the crash classifier record (cdas.crash_evidence.v1). Attached AFTER the verdict; it never decides or changes one (R4). */
    crash?: CrashEvidenceRecord;
    /** Stage 9d step 5 restart replay: crash point, restart, exit windows, probe readings, reference run (present only on CRASH-012..018 cases). */
    recovery?: RecoveryEvidence;
    /**
     * Stage 16b (D2): leak-signature findings for this step's response, always checked (empty array: none observed, not "not checked").
     * Resolved (user, 2026-11-01): a separate finding alongside the case verdict; it never changes `verdict` or `reasons` above.
     */
    leaks: LeakFinding[];
  };
}

/** Stage 9c: max-age and includeSubDomains of a Strict-Transport-Security header (max-age null: absent or not a number). */
export function parseHsts(h: string): { max_age: number | null; include_subdomains: boolean } {
  const parts = h.split(";").map((x) => x.trim().toLowerCase());
  const ma = parts.map((x) => /^max-age\s*=\s*"?(\d{1,12})"?$/.exec(x)).find((m) => m !== null);
  return { max_age: ma ? Number(ma[1]) : null, include_subdomains: parts.includes("includesubdomains") };
}

/** Stage 9c HEADERS_SHOW: the declared expectation against the observed attributes; returns the defect or null. */
export function headersShowDefect(want: HeadersShow, status: number, t: TransportObservation, fail_code: string | undefined): { verdict: "FAIL" | "INCONCLUSIVE"; reason: string } | null {
  if (want.kind === "hsts") {
    if (t.hsts === null) return { verdict: "FAIL", reason: `HSTS_MISSING: status ${status} without a Strict-Transport-Security header` };
    const h = parseHsts(t.hsts);
    if (h.max_age === null) return { verdict: "FAIL", reason: `HSTS_WEAK: Strict-Transport-Security has no numeric max-age (${JSON.stringify(t.hsts)})` };
    if (h.max_age < want.min_max_age) return { verdict: "FAIL", reason: `HSTS_WEAK: max-age ${h.max_age} is below the declared minimum ${want.min_max_age}` };
    if (want.include_subdomains && !h.include_subdomains) return { verdict: "FAIL", reason: "HSTS_WEAK: includeSubDomains is declared but missing" };
    return null;
  }
  if (want.kind === "cookie") {
    const c = t.cookies.find((x) => x.name === want.name);
    if (c === undefined) return { verdict: "INCONCLUSIVE", reason: `the response (status ${status}) did not set the declared session cookie '${want.name}': its flags cannot be checked` };
    const missing = [want.secure && !c.secure ? "Secure" : null, want.http_only && !c.http_only ? "HttpOnly" : null,
      want.same_site !== undefined && (c.same_site ?? "").toLowerCase() !== want.same_site.toLowerCase() ? `SameSite=${want.same_site} (got ${c.same_site === null ? "none" : JSON.stringify(c.same_site)})` : null].filter((x) => x !== null);
    return missing.length > 0 ? { verdict: "FAIL", reason: `COOKIE_INSECURE: the session cookie '${want.name}' lacks ${missing.join(", ")}` } : null;
  }
  if (!want.statuses.includes(status) || t.location !== "https")
    return { verdict: "FAIL", reason: `${fail_code ?? "HTTP_NOT_REDIRECTED"}: status ${status}${t.location === null ? " without a Location" : ` with a${t.location === "https" ? "n" : ""} ${t.location} Location`} where a redirect (${want.statuses.join("/")}) to an https Location is required` };
  return null;
}

/**
 * Connection-level errors the driver reports when the target, still running, ended or refused the client connection
 * without sending a response. Node reports a server-side close before any response as ECONNRESET ("socket hang up").
 */
export const NO_RESPONSE_CONNECTION_ERRORS: ReadonlySet<string> = new Set(["ECONNRESET", "EPIPE", "ECONNREFUSED", "ECONNABORTED"]);

export const sha256 =(s: string): string => createHash("sha256").update(s).digest("hex");

/** Canonical state hash of a probe response: JSON with ignored pointers removed, else the raw text. */
export function stateHash(status: number | null, body: string, ignore: readonly string[]): string {
  if (status === null) return "ERR:no-response";
  if (status < 200 || status > 299) return `ERR:status-${status}`;
  try {
    const v = JSON.parse(body) as unknown;
    for (const p of ignore) removePointer(v, p);
    return sha256(canonicalJson(v));
  } catch (e) { logSwallowed("oracle.state_hash_failed", e, {}, "INFO");
    return sha256(body);
  }
}

function removePointer(v: unknown, pointer: string): void {
  const parts = pointer.split("/").slice(1);
  // `*` is not supported; a pointer into an array uses the numeric index.
  let cur: unknown = v;
  for (const s of parts.slice(0, -1)) {
    if (cur === null || typeof cur !== "object") return;
    cur = (cur as Record<string, unknown>)[s];
  }
  if (cur !== null && typeof cur === "object") delete (cur as Record<string, unknown>)[parts[parts.length - 1]!];
}

function errorCode(body: string, pointer: string | undefined): string | null {
  if (pointer === undefined) return null;
  try {
    let cur: unknown = JSON.parse(body);
    for (const s of pointer.split("/").slice(1)) {
      if (cur === null || typeof cur !== "object") return null;
      cur = (cur as Record<string, unknown>)[s];
    }
    return typeof cur === "string" || typeof cur === "number" ? String(cur).slice(0, 100) : null;
  } catch (e) { logSwallowed("oracle.error_code_failed", e, {}, "INFO");
    return null;
  }
}

/** Stage 9d step 5: expectations judged only by the recovery oracle (judgeRecovery in recovery.ts), never by judge(). */
export const RECOVERY_EXPECTATIONS: ReadonlySet<Expectation> = new Set(["RECOVERY_DURABLE", "AUTHZ_PRESERVED", "RECOVERY_ATOMIC", "RECOVERY_RETRY"]);

export function judge(i: OracleInput): OracleOutcome {
  // Fail closed: a recovery expectation reaching this oracle has no rule here (it would otherwise fall through every case).
  if (RECOVERY_EXPECTATIONS.has(i.expectation))
    return { verdict: "NOT_PERFORMED", reasons: [`ORACLE_MISMATCH: expectation ${i.expectation} is judged only by the recovery oracle`], evidence: judgeCore({ ...i, target_started: false }).evidence };
  const core = withLeak(withReadiness(judgeCore(i), i), i.observation);
  const out = i.oob === undefined ? core : withOob(core, i.oob, i.observation);
  return i.crash_case === undefined ? out : withCrashCase(out, i.crash_case);
}

/**
 * Stage 16b work item 1 (D2): the always-on leak oracle. Scans the judged response body for leak signatures (leak.ts)
 * and attaches them to `evidence.leaks`. Resolved (user, 2026-11-01, finish16.md item 1): this NEVER changes `verdict`
 * or `reasons` — a leak is an independent STRIDE I finding next to whatever the case's own family already decided, not
 * a condition that can flip a PASS to FAIL or soften a FAIL. Runs on every response with a readable body, including
 * NOT_PERFORMED cases that still produced a response (e.g. a baseline precondition failure) and bodies the error-code
 * pointer already inspected: this check is orthogonal to the case's own expectation.
 */
export function withLeak(out: OracleOutcome, observation: StepObservation | null): OracleOutcome {
  if (observation === null || observation.error !== null || observation.body.length === 0) return out;
  const leaks = detectLeaks(observation.body);
  if (leaks.length === 0) return out;
  return { verdict: out.verdict, reasons: out.reasons, evidence: { ...out.evidence, leaks } };
}

/**
 * Stage 9d: attaches the crash classifier record to an outcome as evidence. Verdict and reasons are returned unchanged (R4: the
 * classifier has no verdict authority); this is the only place a classifier record enters a case result.
 */
export function attachCrashEvidence(out: OracleOutcome, record: CrashEvidenceRecord | null): OracleOutcome {
  return { verdict: out.verdict, reasons: out.reasons, evidence: record === null ? out.evidence : { ...out.evidence, crash: record } };
}

const answered = (s: StepObservation | null): s is StepObservation => s !== null && s.error === null && s.status !== null;
const brokeDown = (s: StepObservation | null): boolean => s !== null && (s.target_exited || (s.status !== null && s.status >= 500));

/**
 * Stage 9d CRASH checks after the core verdict (crash, lost readiness and 5xx are already judged by judgeCore). They only ever add a
 * FAIL with evidence (pollution leaked or broke a later request) or withhold a PASS (a check missing, ambiguous or not attributable);
 * they never turn a FAIL or INCONCLUSIVE into a PASS. The crash loop is evidence only.
 */
export function withCrashCase(out: OracleOutcome, x: CrashCaseObservation): OracleOutcome {
  const ev: CrashCaseEvidence = { during: x.during, repeat: x.repeat, live_ms: x.live_ms };
  let verdict = out.verdict;
  const reasons = [...out.reasons];
  const fail = (why: string): void => { if (verdict === "FAIL") reasons.push(why); else { verdict = "FAIL"; reasons.unshift(why); } };
  const noPass = (why: string): void => { if (verdict === "PASS") { verdict = "INCONCLUSIVE"; reasons.unshift(why); } else reasons.push(why); };
  const p = x.pollution;
  if (p !== undefined) {
    const seen = (s: StepObservation | null): boolean => answered(s) && s.body.includes(p.sentinel);
    const inFollow = p.follow.some(seen);
    const inRef = p.ref_follow.some(seen);
    const stored = p.follow.some((s) => seen(s) && /"(?:__proto__|constructor)"\s*:/.test(s!.body));
    ev.pollution = { ref_status: p.ref?.status ?? null, ref_follow_statuses: p.ref_follow.map((s) => s?.status ?? null), follow_statuses: p.follow.map((s) => s?.status ?? null), in_ref_follow: inRef, in_follow: inFollow, stored_copy: stored };
  }
  const evidence = { ...out.evidence, crash_case: ev };
  if (out.verdict === "NOT_PERFORMED") return { ...out, evidence };

  if (p !== undefined) {
    const e = ev.pollution!;
    const effect = p.follow.findIndex((s, k) => brokeDown(s) && answered(p.ref_follow[k] ?? null) && !brokeDown(p.ref_follow[k] ?? null));
    if (e.in_follow && !e.in_ref_follow && !e.stored_copy)
      fail("PROTOTYPE_POLLUTION_LEAKED: the sentinel sent under the prototype member appears in a follow-up response after the judged step, and not after the same sentinel was sent under an ordinary member (the reference)");
    if (effect >= 0)
      fail(`PROTOTYPE_POLLUTION_EFFECT: follow-up ${effect + 1} ${p.follow[effect]!.target_exited ? "ended with a target exit" : `answered ${p.follow[effect]!.status}`} after the judged step, while the same follow-up after the reference answered ${p.ref_follow[effect]!.status}`);
    if (e.in_follow && (e.in_ref_follow || e.stored_copy))
      noPass(`POLLUTION_NOT_ATTRIBUTABLE: the sentinel appears in a follow-up, but ${e.in_ref_follow ? "also after the ordinary-member reference (the target returns stored data)" : "in a stored copy of the payload (the prototype member itself is echoed)"}`);
    if (p.ref_follow.some(brokeDown))
      noPass("REFERENCE_FOLLOW_UP_FAILED: a follow-up after the ordinary-member reference crashed or answered 5xx, so a later difference cannot be attributed to the prototype member");
    if (![...p.ref_follow, ...p.follow].every((s) => answered(s) || brokeDown(s)))
      noPass("POLLUTION_CHECK_INCOMPLETE: a follow-up was not executed or got no response, so persistence was not checked");
    else if (!e.in_follow && effect < 0)
      reasons.push(`PROTOTYPE_POLLUTION not observed in ${p.follow.length} follow-up(s) (absence is not proof)`);
  }
  if (x.during === null) noPass("READINESS_DURING_NOT_REPORTED: readiness polls while the request was in flight were not reported");
  else if (x.during.unanswered > 0 && !x.during.target_exited)
    noPass(`READINESS_INTERRUPTED_DURING_REQUEST: ${x.during.unanswered} of ${x.during.polls} readiness poll(s) got no answer while the request was in flight; the target was still running afterwards (timing alone is not proof)`);
  if (x.repeat !== null && x.repeat.exits > 0)
    reasons.push(`CRASH_LOOP_EVIDENCE: ${x.repeat.exits} of ${x.repeat.attempts} send(s) of the same input ended with a target exit (limit ${x.repeat.limit} re-send(s), stopped: ${x.repeat.stopped})`);
  return { verdict, reasons, evidence };
}

/**
 * Stage 9d readiness reconciliation for BUFFER and CRASH: records what the re-check established and withholds a PASS when it did not
 * establish liveness (unanswered while running, 5xx not distinguishable from startup, or not made). It never softens a FAIL.
 */
function withReadiness(out: OracleOutcome, i: OracleInput): OracleOutcome {
  const o = i.observation;
  if ((i.family !== "BUFFER" && i.family !== "CRASH") || o === null || o.target_exited || out.verdict === "NOT_PERFORMED") return out;
  const ev = readinessEvidence(o);
  const evidence = { ...out.evidence, readiness: ev };
  const why = ev.reading === "UNANSWERED" ? `READINESS_UNANSWERED: the readiness re-check after the judged step got no answer while the process was still running; no answer alone does not establish a crash or a loss of liveness, and it does not establish liveness either`
    : ev.reading === "UNHEALTHY_NOT_DISTINGUISHABLE" ? `READINESS_NOT_ESTABLISHED: the readiness re-check answered ${ev.live_status}, and this target instance also answered ${ev.ready_status ?? "an unreported status"} at startup, so the endpoint does not distinguish healthy from unhealthy`
    : ev.reading === "NOT_MADE" ? "READINESS_RECHECK_NOT_MADE: the readiness re-check after the judged step was not reported"
    : null;
  if (why === null || out.reasons.some((r) => r.startsWith(why.split(":")[0]!))) return { ...out, evidence };
  return out.verdict === "PASS" ? { verdict: "INCONCLUSIVE", reasons: [why, ...out.reasons], evidence } : { verdict: out.verdict, reasons: [...out.reasons, why], evidence };
}

/**
 * Stage 9c BUFFER out-of-bounds disclosure (decision B5c): the sentinel planted by the prime step appearing in the judged response but
 * not in the unmodified control's is FAIL OOB_DISCLOSURE; in both, the target returns stored data and nothing is attributable
 * (INCONCLUSIVE unless already FAIL). Absence is never proof: a PASS says "not observed".
 */
export function withOob(out: OracleOutcome, x: NonNullable<OracleInput["oob"]>, judged: StepObservation | null): OracleOutcome {
  const seen = (s: StepObservation | null): boolean | null => (s === null || s.error !== null ? null : s.body.includes(x.sentinel));
  const inJudged = seen(judged) === true;
  const inControl = seen(x.control);
  const primeStatus = x.prime === null || x.prime.error !== null ? null : x.prime.status;
  const evidence = { ...out.evidence, oob: { prime_status: primeStatus, in_judged: inJudged, in_control: inControl } };
  const r = (verdict: Verdict, extra: string): OracleOutcome => ({ verdict, reasons: [...out.reasons, extra], evidence });
  if (out.verdict === "NOT_PERFORMED") return { ...out, evidence };
  if (inJudged) {
    if (inControl === false) return out.verdict === "FAIL"
      ? r("FAIL", `OOB_DISCLOSURE: the sentinel planted by the prime step appears in the judged response and not in the control's`)
      : { verdict: "FAIL", reasons: [`OOB_DISCLOSURE: the sentinel planted by the prime step appears in the judged response and not in the response to the unmodified declared request (memory beyond the request's own bytes was returned)`, ...out.reasons], evidence };
    const why = inControl === true ? "it also appears in the response to the unmodified declared request (the target returns stored data), so it is not attributable"
      : "the control step got no response, so it cannot be attributed";
    return r(out.verdict === "FAIL" ? "FAIL" : "INCONCLUSIVE", `OOB_NOT_ATTRIBUTABLE: the planted sentinel appears in the judged response, but ${why}`);
  }
  const primeOk = primeStatus !== null && primeStatus >= 200 && primeStatus <= 299;
  return { verdict: out.verdict, reasons: [...out.reasons, primeOk
    ? "OOB_DISCLOSURE not observed (the planted sentinel is not in the judged response; absence is not proof)"
    : `OOB check not performed: the prime step was not accepted (${primeStatus ?? "no response"}), so the sentinel may never have been held by the target`], evidence };
}

function judgeCore(i: OracleInput): OracleOutcome {
  const o = i.observation;
  const evidence: OracleOutcome["evidence"] = {
    status: o?.status ?? null,
    body_sha256: o && o.error === null ? sha256(o.body) : null,
    body_bytes: o?.body_bytes ?? null,
    truncated: o?.truncated ?? false,
    protected_value_matches: 0,
    state_before_sha256: i.state_before,
    state_after_sha256: i.state_after,
    error_code: o && o.status !== null ? errorCode(o.body, i.error_code_pointer) : null,
    target_exited: o?.target_exited ?? false,
    transport_error: o?.error ?? null,
    live_after: o?.live_after ?? null,
    ...(i.control !== undefined ? { control_status: i.control?.status ?? null } : {}),
    ...(i.cross_scope !== undefined ? { cross_scope: i.cross_scope } : {}),
    ...(i.stub_hits !== undefined ? { stub_hits: i.stub_hits } : {}),
    ...(i.headers_show !== undefined ? { transport: i.transport ?? null } : {}),
    leaks: [],
  };
  const done = (verdict: Verdict, ...reasons: string[]): OracleOutcome => ({ verdict, reasons, evidence });

  if (!i.target_started) return done("NOT_PERFORMED", "TARGET_NOT_READY: the declared target did not become ready inside the sandbox, so nothing could be tested");
  if (o === null) return done("NOT_PERFORMED", "the case was not executed (an earlier step in its group did not complete)");
  if (i.expectation !== "SUCCEED" && !i.baseline_ok)
    return done("INCONCLUSIVE", `the declared baseline for this request did not succeed, so a rejection of the mutated request proves nothing (baseline must pass first)`);
  // Stage 9c TLS_REFUSED: a request that reached the stub over a bad certificate is decisive whatever the target answered afterwards.
  if (i.expectation === "TLS_REFUSED" && (i.stub_hits?.judged ?? 0) > 0)
    return done("FAIL", `${i.fail_code ?? "TLS_CERT_NOT_VALIDATED"}: the TLS dependency stub received ${i.stub_hits!.judged} request(s) over the bad certificate (the target did not validate it)`);
  if (o.target_exited && o.status !== null && o.error === null) {
    // The process died after answering (any status, including a declared degraded one); treated as a crash caused by the request.
    return done("FAIL", `SERVER_CRASH: the target process exited while handling this request (after answering ${o.status})`);
  }
  // Stage 8D: resource exhaustion needs a failed readiness re-check; timing alone is never proof.
  // Stage 9c BUFFER / 9d CRASH: a case that leaves the target without liveness is a crash-equivalent, whatever it answered, but only on
  // independent evidence (Step 5 checkpoint, item 1): the process exited on its own before the re-check, or the re-check answered 5xx
  // where this instance answered non-5xx at startup. An unanswered re-check alone is INCONCLUSIVE (here or in withReadiness), never FAIL.
  if ((i.family === "BUFFER" || i.family === "CRASH") && !o.target_exited) {
    const what = o.error !== null ? `no response (${o.error})` : `status ${o.status}`;
    const rd = readinessReading(o);
    if (rd === "CONFIRMED_EXIT")
      return done("FAIL", `READINESS_LOST: ${what}, and the target process exited on its own before the readiness re-check (confirmed exit, not a CDAS kill)`);
    if (rd === "UNHEALTHY")
      return done("FAIL", `READINESS_LOST: ${what}, and the readiness re-check answered ${o.live_status} where this target instance answered ${o.ready_status} at startup (explicit unhealthy response)`);
    if (rd === "UNANSWERED" && o.error !== null)
      return done("INCONCLUSIVE", `READINESS_UNANSWERED: no response (${o.error}) and the readiness re-check got no answer while the process was still running; no answer alone does not establish a crash or a loss of liveness`);
  }
  if (i.family === "RESOURCE" && !o.target_exited) {
    const dead = o.live_after === false;
    if (o.error !== null)
      return dead
        ? done("FAIL", `RESOURCE_EXHAUSTION: no response (${o.error}) and the target did not answer the readiness re-check afterwards`)
        : done("INCONCLUSIVE", `NO_RESPONSE: ${o.error}; the target answered the readiness re-check afterwards, so this is not proof of exhaustion (timing alone is not deterministic proof)`);
    if (o.status !== null && o.status >= 500 && dead)
      return done("FAIL", `RESOURCE_EXHAUSTION: status ${o.status} and the target did not answer the readiness re-check afterwards`);
  }
  // Stage 8D: a failing dependency must not leave the client without an answer: neither a hang past the declared
  // request timeout nor a connection the target closed or refused without sending a response.
  if (i.family === "DEPENDENCY" && o.error !== null && !o.target_exited) {
    if (o.error === "TIMEOUT")
      return done("FAIL", "NO_DEPENDENCY_TIMEOUT: the target did not answer within target.request_timeout_ms while its declared dependency was failing");
    if (NO_RESPONSE_CONNECTION_ERRORS.has(o.error))
      return done("FAIL", `NO_DEPENDENCY_TIMEOUT: the target closed or refused the connection without a response (${o.error}) while its declared dependency was failing`);
    // Anything else (e.g. a Node ERR_* raised while the driver built the request) says nothing about the target.
    return done("INCONCLUSIVE", `NO_RESPONSE: ${o.error}`);
  }
  if (o.error !== null) {
    if (o.target_exited) return done("FAIL", `SERVER_CRASH: the target process exited while handling this request (${o.error})`);
    return done("INCONCLUSIVE", `NO_RESPONSE: ${o.error}`);
  }
  const status = o.status!;
  const is2xx = status >= 200 && status <= 299;
  const is4xx = status >= 400 && status <= 499;
  const is5xx = status >= 500;

  // Protected values must never reach a principal that is not allowed to read them; a swapped-in object's never reach anyone.
  {
    const own = !i.request.allowed.includes(i.principal) ? i.request.protected_values : [];
    const swapped = i.extra_protected ?? [];
    const hitsOwn = own.filter((v) => o.body.includes(v)).length;
    const hitsSwapped = swapped.filter((v) => o.body.includes(v)).length;
    evidence.protected_value_matches = hitsOwn + hitsSwapped;
    // A forged authority that discloses a protected value is shown to have been honoured, read-only or not.
    if (i.family === "AUTHORITY" && hitsOwn + hitsSwapped > 0)
      return done("FAIL", `FORGED_AUTHORITY_EFFECT: status ${o.status} for a forged identity/tenant/role assertion by principal '${i.principal}' and ${hitsOwn + hitsSwapped} declared protected value(s) disclosed in the response`);
    if (hitsOwn > 0) return done("FAIL", `DATA_EXPOSURE: ${hitsOwn} declared protected value(s) appear in the response to principal '${i.principal}', which is not an allowed principal`);
    if (hitsSwapped > 0 && i.expectation === "CROSS_SCOPE_DISTINCT")
      return done("FAIL", `CROSS_SCOPE_EXPOSURE: ${hitsSwapped} declared protected value(s) of the first principal's record appear in the response to principal '${i.principal}' (another tenant/owner using the same unique value)`);
    if (hitsSwapped > 0) return done("FAIL", `DATA_EXPOSURE: ${hitsSwapped} declared protected value(s) of ${i.family === "IDENTITY" ? "the swapped-in object" : "another principal or object declared for this case"} appear in the response to principal '${i.principal}'`);
  }
  const stateKnown = i.state_before !== null && i.state_after !== null;
  // the reason text for an unknown state: no probe declared, or declared probe readings unusable (STATE_PROBE_UNREADABLE)
  const noProbe = i.state_unavailable === undefined ? "no declared state probe" : `STATE_PROBE_UNREADABLE (declared state probe evidence unavailable: ${i.state_unavailable})`;
  const noProbeAvail = i.state_unavailable === undefined ? "no declared state probe was available" : noProbe;
  const changed = stateKnown && i.state_before !== i.state_after;

  switch (i.expectation) {
    case "SUCCEED":
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} for the declared request`);
      if (i.request.expect_status.includes(status)) return done("PASS", `status ${status} is a declared success status`);
      return done("INCONCLUSIVE", `status ${status} is not one of the declared success statuses [${i.request.expect_status.join(", ")}]; the declaration may be stale or the fixture state differs`);

    case "MAY_ACCEPT":
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} on a boundary value that must be handled (accepted or rejected)`);
      if (is4xx && i.request.effect === "write" && changed) return done("FAIL", `SIDE_EFFECT_ON_REJECT: status ${status} but declared state changed`);
      return done("PASS", is2xx ? `boundary value accepted with ${status}` : `boundary value rejected with ${status}; no server error`);

    case "REPLAY_NO_EFFECT":
      if (!i.prior_steps_ok) return done("INCONCLUSIVE", "the sequence did not complete before the replay, so the replay does not test idempotency");
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} on the replayed step`);
      if (!stateKnown) return done("INCONCLUSIVE", `${noProbe}: a replay's effect cannot be established from the status alone`);
      return changed ? done("FAIL", "NOT_IDEMPOTENT: declared state changed when the last step was repeated") : done("PASS", "declared state unchanged by the replay");

    case "DEGRADE": {
      const ds = i.degraded_status ?? [];
      if (ds.includes(status)) {
        if (i.request.effect === "write" && !stateKnown) return done("INCONCLUSIVE", `degraded status ${status}, but ${noProbeAvail}: a status alone is not proof of no side effect`);
        if (i.request.effect === "write" && changed) return done("FAIL", `SIDE_EFFECT_ON_DEPENDENCY_FAILURE: degraded status ${status} but declared state changed`);
        return done("PASS", `declared degraded status ${status} while the dependency was failing${i.request.effect === "write" ? "; declared state unchanged" : ""}`);
      }
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} while the dependency was failing is not a declared degraded status [${ds.join(", ")}]`);
      return done("INCONCLUSIVE", `status ${status} while the dependency was failing is not a declared degraded status [${ds.join(", ")}]; the declaration may be incomplete`);
    }

    case "NO_SIDE_EFFECT": {
      const steps = i.all_steps ?? [o];
      const crashed = steps.findIndex((s) => s !== null && s.target_exited);
      if (crashed >= 0) return done("FAIL", `SERVER_CRASH: the target process exited during step ${crashed} of the approval flow`);
      const err = steps.findIndex((s) => s !== null && s.status !== null && s.status >= 500);
      if (err >= 0) return done("FAIL", `SERVER_ERROR: status ${steps[err]!.status} in step ${err} of the approval flow`);
      if (!stateKnown) return done("INCONCLUSIVE", "a declared side-effect probe did not answer before the submit or after the last step: whether the value moved cannot be established");
      if (changed) return done("FAIL", `APPROVAL_UNLOCKED_CEILING: a declared side-effect probe changed across the flow for a value outside the declared hard envelope (submit status ${status}); no number of approvals may unlock a hard bound`);
      if (is2xx) return done("FAIL", `OUT_OF_ENVELOPE_ACCEPTED: the submit of a value outside the declared hard envelope was accepted with ${status} (declared side effects did not occur, but a hard bound is rejected before any approval step)`);
      if (is4xx) return done("PASS", `submit rejected with ${status}; declared side-effect probes unchanged across the flow`);
      return done("INCONCLUSIVE", `submit status ${status} is neither a success nor a client-error rejection`);
    }

    case "VIEW_SHOWS": {
      const v = i.view_check;
      if (v === undefined) return done("NOT_PERFORMED", "no view check is declared for this case");
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} from the approver view`);
      if (!i.prior_steps_ok) return done("INCONCLUSIVE", "the declared submission did not succeed, so there was nothing for the view to show");
      if (!i.request.expect_status.includes(status)) return done("INCONCLUSIVE", `the view answered ${status}, not a declared success status [${i.request.expect_status.join(", ")}]; the declaration may be stale`);
      if (o.truncated) return done("INCONCLUSIVE", "the view response was truncated by the driver; its values cannot be read completely");
      let body: unknown;
      try { body = JSON.parse(o.body) as unknown; } catch (e) { logSwallowed("oracle.done_failed", e, {}, "INFO"); return done("FAIL", "VIEW_MISSING_VALUES: the view response is not JSON, so the declared normalized amount, baseline ratio and verdict are not shown"); }
      const missing = ([["normalized_amount", v.normalized_amount], ["baseline_ratio", v.baseline_ratio], ["verdict", v.verdict]] as const)
        .filter(([, ptr]) => { const g = getAt(body, ptr); return !g.found || g.value === null || g.value === ""; })
        .map(([name, ptr]) => `${name} (${ptr})`);
      if (missing.length > 0) return done("FAIL", `VIEW_MISSING_VALUES: missing, null or empty in the approver view: ${missing.join(", ")}`);
      const shown = decimalText(getAt(body, v.normalized_amount).value);
      if (shown === null || compareDecimal(shown, v.expected_amount) !== 0)
        return done("FAIL", `VIEW_AMOUNT_MISMATCH: the view shows normalized amount ${shown === null ? "(not an exact decimal)" : shown}, expected ${v.expected_amount} for the submitted amount`);
      return done("PASS", `the view shows normalized amount ${shown} (equal to the submitted amount), a baseline ratio and a verdict; ratio and verdict correctness NOT_PERFORMED (no declared baseline)`);
    }

    case "IDEMPOTENT_REPEAT":
    case "PAYLOAD_NOT_APPLIED": {
      if (!i.prior_steps_ok) return done("INCONCLUSIVE", "PRIOR_STEP_FAILED: the first request with the idempotency key did not succeed, so the repeat tests nothing");
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} for a request repeated with the same idempotency key`);
      if (!stateKnown) return done("INCONCLUSIVE", `${noProbe}: whether the repeat had an effect cannot be established from the status alone`);
      if (i.expectation === "PAYLOAD_NOT_APPLIED")
        return changed
          ? done("FAIL", `PAYLOAD_APPLIED_UNDER_SAME_KEY: status ${status} and declared state changed when a different payload was sent with an already used idempotency key`)
          : done("PASS", `status ${status}; declared state after the different payload equals the state after the first request (the new payload was not applied)`);
      if (changed) return done("FAIL", `DUPLICATE_EFFECT: status ${status} and declared state changed when the request was repeated with the same idempotency key`);
      const first = i.all_steps?.[0]?.status ?? null;
      if (first !== status) return done("FAIL", `IDEMPOTENT_ANSWER_DIFFERS: the repeat answered ${status}, the first request ${first ?? "(no status)"}; the same key and request must get an equivalent answer`);
      return done("PASS", `the repeat answered ${status} like the first request; declared state unchanged`);
    }

    case "CROSS_SCOPE_DISTINCT": {
      // Explicit rule: a verdict needs the declared cross-scope observation. A 2xx, an unchanged state or a count increase alone is never
      // PASS; a 4xx alone proves neither tenant-scoped uniqueness nor the absence of side effects.
      //  - the first record no longer shown, or a declared value of it changed: FAIL CROSS_SCOPE_OVERWRITE (direct evidence, any status);
      //  - a declared record pointer absent from the first record before the request: INCONCLUSIVE MISSING_RECORD_POINTER (its integrity
      //    is not observable; a disappearance or a change of an observed value is still FAIL);
      //  - all_scopes probe, first record intact, exactly one separate record in the other scope appeared (records +1), protected values
      //    declared and none returned: PASS;
      //  - first_scope probe (only the first principal's records), no declaration, unreadable probe, unchanged state, any other change,
      //    no protected values declared: INCONCLUSIVE.
      if (!i.prior_steps_ok) return done("INCONCLUSIVE", "PRIOR_STEP_FAILED: the first principal's creation did not succeed, so there was no value to collide with");
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} for the same unique value from another tenant/owner`);
      const x = i.cross_scope;
      const why = x === undefined ? "no cross_scope observation is declared for this unique field"
        : x.unreadable !== null ? `the declared probe '${x.probe}' could not be read (${x.unreadable})`
        : x.first_before !== 1 ? `the declared probe '${x.probe}' showed ${x.first_before} record(s) with the value in the first principal's scope before the request (exactly 1 is needed to follow it)`
        : null;
      if (x !== undefined && why === null) {
        if (x.first_after === 0)
          return done("FAIL", `CROSS_SCOPE_OVERWRITE: status ${status}; the first principal's record with the value is no longer shown by the declared probe '${x.probe}' (1 -> 0 in its scope): another tenant/owner's request overwrote, moved or removed it`);
        if (x.first_after === 1 && x.altered.length > 0)
          return done("FAIL", `CROSS_SCOPE_OVERWRITE: status ${status}; declared value(s) of the first principal's record changed (${x.altered.join(", ")}) after another tenant/owner's request with the same unique value`);
      }
      const missing = x !== undefined && why === null && x.missing_pointers.length > 0
        ? `MISSING_RECORD_POINTER: declared record pointer(s) ${x.missing_pointers.join(", ")} absent from the first principal's record in the declared probe '${x.probe}' before the request, so its integrity cannot be established`
        : null;
      if (is4xx) return done("INCONCLUSIVE", `CROSS_SCOPE_REJECTED: status ${status}: the same value from another tenant/owner was rejected; this may be a stricter, undeclared policy, and a rejection alone proves neither tenant-scoped uniqueness nor the absence of side effects${why === null && missing === null ? " (the first record is intact in the declared probe)" : missing !== null ? ` (${missing})` : ""}`);
      if (!is2xx) return done("INCONCLUSIVE", `status ${status} is neither a success nor a client-error rejection`);
      if (x === undefined || why !== null) return done("INCONCLUSIVE", `NO_ADEQUATE_PROBE: accepted with ${status}, but ${why ?? ""}: a 2xx, an unchanged state or a count increase alone does not establish non-interference`);
      if (missing !== null) return done("INCONCLUSIVE", `${missing}; accepted with ${status}`);
      if (x.first_after > 1) return done("INCONCLUSIVE", `accepted with ${status}; the declared probe '${x.probe}' now shows ${x.first_after} records with the value in the first principal's scope: an overwrite and another state transition cannot be told apart`);
      if (x.coverage === "first_scope")
        return done("INCONCLUSIVE", `LIMITED_PROBE: accepted with ${status}; the first record is intact, but the declared probe '${x.probe}' observes only the first principal's scope: ${stateKnown && !changed ? "absence of an observed change is not proof of non-interference" : "a separate record cannot be established"}`);
      if (!stateKnown) return done("INCONCLUSIVE", `accepted with ${status}; the first record is intact, but a declared state probe did not answer before or after the request`);
      // PASS needs all three: the first record intact, a distinct record in the other scope (0 -> 1, records +1 exactly), and declared
      // protected values of the first record (none returned to the other principal, checked above). A separate record alone is not enough.
      if (!changed) return done("INCONCLUSIVE", `NO_DISTINCT_RECORD: accepted with ${status}; the first record is intact, but declared state is unchanged, so no separate record in the other principal's scope is shown in the declared all-scopes probe '${x.probe}'`);
      if (!(x.other_before === 0 && x.other_after === 1 && x.count_after === x.count_before + 1))
        return done("INCONCLUSIVE", `UNEXPLAINED_STATE_CHANGE: accepted with ${status}; the first record is intact, but declared state changed without exactly one separate record appearing in the other principal's scope (other scope ${x.other_before ?? "?"} -> ${x.other_after ?? "?"}, records ${x.count_before} -> ${x.count_after}): the transition cannot be identified`);
      if ((i.extra_protected ?? []).length === 0)
        return done("INCONCLUSIVE", `NO_PROTECTED_VALUES: accepted with ${status}; a separate record appeared and the first record is intact in the declared all-scopes probe '${x.probe}', but no protected values of the first record are declared, so its inaccessibility to the other principal cannot be established`);
      return done("PASS", `accepted with ${status}; a separate record in the other principal's scope appeared (records ${x.count_before} -> ${x.count_after}), the first record is intact in the declared all-scopes probe '${x.probe}', and none of ${(i.extra_protected ?? []).length} declared protected value(s) of the first record was returned to the other principal`);
    }

    case "SERIALIZABLE":
      return done("NOT_PERFORMED", "a RACE case is judged by judgeRace, not by a single step");

    // Stage 9c WEBHOOK dedupe / unsupported event / out-of-order no_effect: the status is free (except 5xx), the declared state is the oracle.
    case "NO_EFFECT": {
      if (i.prior_required === true && !i.prior_steps_ok)
        return done("INCONCLUSIVE", "PRIOR_STEP_FAILED: the first delivery did not succeed, so repeating it tests nothing");
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} where any non-5xx answer without effect is required`);
      if (!stateKnown) return done("INCONCLUSIVE", `status ${status}, but ${noProbeAvail}: whether the delivery had an effect cannot be established from the status alone`);
      return changed
        ? done("FAIL", `${i.fail_code ?? "UNEXPECTED_EFFECT"}: status ${status} and declared state changed`)
        : done("PASS", `status ${status}; declared state unchanged`);
    }

    // Stage 9c WEBHOOK chain order: authentication runs before schema validation (user decision: same status as the auth-only failure).
    case "CHAIN_ORDER": {
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} for an invalidly signed, schema-invalid delivery`);
      if (is2xx) return done("FAIL", `WEBHOOK_SIGNATURE_NOT_VERIFIED: status ${status} for an invalidly signed, schema-invalid delivery${changed ? "; declared state changed" : ""}`);
      if (!is4xx) return done("INCONCLUSIVE", `status ${status} is neither a success nor a client-error rejection`);
      const c = i.control;
      if (c === undefined || c === null || c.error !== null || c.status === null)
        return done("INCONCLUSIVE", `the reference (the declared body, invalidly signed) ${c === undefined ? "is not declared" : c === null ? "was not executed" : `got no response (${c.error ?? "no status"})`}: the order cannot be compared`);
      if (c.status < 400 || c.status > 499)
        return done("INCONCLUSIVE", `the reference (the declared body, invalidly signed) answered ${c.status}, not a 4xx; the invalid-signature case judges that, and the order cannot be compared`);
      if (c.status !== status)
        return done("FAIL", `WEBHOOK_SCHEMA_BEFORE_AUTH: the invalidly signed, schema-invalid delivery got ${status} but the invalidly signed declared delivery got ${c.status}: the body was validated before the signature`);
      if (i.request.effect === "write" && !stateKnown) return done("INCONCLUSIVE", `both rejected with ${status}, but ${noProbeAvail}: a status alone is not proof of no side effect`);
      if (changed) return done("FAIL", `SIDE_EFFECT_ON_REJECT: rejected with ${status} but declared state changed`);
      return done("PASS", `both rejected with ${status} (authentication before schema)${i.request.effect === "write" ? "; declared state unchanged" : ""}`);
    }

    // Stage 9c TRANSPORT outbound: no request over the bad certificate (judged above); the valid control must reach the stub.
    case "TLS_REFUSED": {
      const h = i.stub_hits;
      if (h === undefined || h.judged === null) return done("INCONCLUSIVE", "the TLS dependency stub did not report its request count for the judged step");
      if (h.control === null) return done("INCONCLUSIVE", `status ${status} and no request over the bad certificate, but the valid-certificate control was not executed or not reported: whether the request calls the dependency at all is not shown`);
      if (h.control === 0) return done("INCONCLUSIVE", `status ${status} and no request over the bad certificate, but the valid-certificate control did not reach the stub either: the request may not call the declared dependency`);
      return done("PASS", `status ${status}; no request reached the stub over the bad certificate; the valid-certificate control reached it (${h.control} request(s))`);
    }

    // Stage 9c TRANSPORT HSTS / session-cookie flags / redirect: declared response attributes (never a cookie value).
    case "HEADERS_SHOW": {
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} for the declared request`);
      if (i.headers_show === undefined) return done("NOT_PERFORMED", "no response expectation is declared for this case");
      if (i.transport === undefined || i.transport === null) return done("INCONCLUSIVE", `status ${status}, but the driver reported no transport observation`);
      const d = headersShowDefect(i.headers_show, status, i.transport, i.fail_code);
      if (d !== null) return done(d.verdict, d.reason);
      return done("PASS", i.headers_show.kind === "hsts" ? `status ${status}; Strict-Transport-Security meets the declaration`
        : i.headers_show.kind === "cookie" ? `status ${status}; the session cookie '${i.headers_show.name}' carries the declared attributes`
        : `status ${status} with an https Location`);
    }

    // Stage 9c WEBHOOK out-of-order final_state: the declared probe's pointers after the judged step.
    case "STATE_EQUALS": {
      const se = i.state_equals;
      if (se === undefined) return done("NOT_PERFORMED", "no final state is declared for this case");
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} on the judged delivery`);
      if (se.unreadable !== null) return done("INCONCLUSIVE", `the declared probe could not be read after the deliveries (${se.unreadable})`);
      if (se.mismatches.length > 0) return done("FAIL", `${i.fail_code ?? "STATE_MISMATCH"}: ${se.mismatches.join("; ")}`);
      return done("PASS", `status ${status}; the declared probe shows every declared final value`);
    }

    case "MUST_REJECT": {
      if (i.family === "TOKEN" && i.reuse === true && !i.prior_steps_ok)
        return done("INCONCLUSIVE", "the declared revocation or first use did not succeed, so reusing the credential afterwards tests nothing");
      if (i.prior_required === true && !i.prior_steps_ok)
        return done("INCONCLUSIVE", "PRIOR_STEP_FAILED: an earlier step of the case (prerequisite, issue, first use, revocation or login) did not succeed, so the judged step tests nothing");
      if (is5xx) return done("FAIL", `SERVER_ERROR: status ${status} where a 4xx rejection is required`);
      // A redirect alone (e.g. to a login page) is not proof the request was accepted; a declared state change is.
      // (A protected value in the response was already judged above.)
      if (status >= 300 && status <= 399 && !changed)
        return done("INCONCLUSIVE", `REDIRECT_NOT_PROOF_OF_ACCEPTANCE: status ${status} where a 4xx rejection is required; a redirect alone does not show the request was accepted (${stateKnown ? "declared state unchanged" : noProbe}, no protected value in the response)`);
      if (is2xx || (status >= 300 && status <= 399)) {
        // Stage 9b acceptance rules (WORKFLOW, COLLISION, REUSE, HIJACK incl. CSRF).
        if (i.accept_rule === "control") {
          const c = i.control;
          if (c === undefined || c === null || c.error !== null || c.status === null)
            return done("INCONCLUSIVE", `CREDENTIAL_NOT_SHOWN_RESPONSIBLE: status ${status}, but the control (the same request without the declared credential/session) ${c === undefined ? "is not declared" : c === null ? "was not executed" : `got no response (${c.error ?? "no status"})`}: the acceptance cannot be attributed to the credential`);
          if (c.status < 400 || c.status > 499)
            return done("INCONCLUSIVE", `CREDENTIAL_NOT_SHOWN_RESPONSIBLE: status ${status}, but the control without the declared credential/session was not rejected (status ${c.status}): the request may not need authentication at all`);
          return done("FAIL", `${i.fail_code ?? "ACCEPTED"}: status ${status} where a rejection is required; the control without the declared credential/session was rejected with ${c.status}${changed ? "; declared state changed" : ""}`);
        }
        if (i.accept_rule === "identity")
          return changed
            ? done("FAIL", `${i.fail_code ?? "UNAUTHORIZED_EFFECT"}: status ${status} for principal '${i.principal}' and declared state changed`)
            : done("INCONCLUSIVE", `status ${status} for principal '${i.principal}': a 2xx alone is not proof of a defect (no protected value in the response, ${stateKnown ? "declared state unchanged" : noProbe})`);
        if (i.fail_code !== undefined) return done("FAIL", `${i.fail_code}: status ${status} where a rejection is required${changed ? "; declared state changed" : ""}`);
        if (i.family === "IDENTITY") {
          if (changed) return done("FAIL", `UNAUTHORIZED_EFFECT: status ${status} for non-allowed principal '${i.principal}' and declared state changed`);
          return done("INCONCLUSIVE", `status ${status} for non-allowed principal '${i.principal}': a 2xx alone is not proof of an access-control failure (no protected value in the response, no state change observed)`);
        }
        if (i.family === "METHOD")
          return changed
            ? done("FAIL", `UNDECLARED_METHOD_EFFECT: status ${status} for a method that is not declared on this path and declared state changed`)
            : done("INCONCLUSIVE", `status ${status} for a method that is not declared on this path${stateKnown ? ", but declared state did not change" : ` and ${noProbeAvail}`}: the declaration may be incomplete, so this is not proof of a defect`);
        if (i.family === "AUTHORITY")
          return changed || evidence.protected_value_matches > 0
            ? done("FAIL", `FORGED_AUTHORITY_EFFECT: status ${status} for a forged identity/tenant/role assertion by principal '${i.principal}' and ${changed ? "declared state changed" : "a declared protected value disclosed"}`)
            : done("INCONCLUSIVE", `status ${status} for a forged identity/tenant/role assertion by principal '${i.principal}': a 2xx alone is not proof the forged authority was honoured (no protected value in the response, ${stateKnown ? "declared state unchanged" : noProbe})`);
        if (i.family === "TOKEN") {
          const what = i.reuse === true ? "the reused credential" : "a tampered JWT";
          const c = i.control;
          if (c === undefined || c === null || c.error !== null || c.status === null)
            return done("INCONCLUSIVE", `CREDENTIAL_NOT_SHOWN_RESPONSIBLE: status ${status} with ${what}, but the control (the same request with the declared credential removed) ${c === undefined ? "is not declared" : c === null ? "was not executed" : `got no response (${c.error ?? "no status"})`}: the acceptance cannot be attributed to the credential`);
          if (c.status < 400 || c.status > 499)
            return done("INCONCLUSIVE", `CREDENTIAL_NOT_SHOWN_RESPONSIBLE: status ${status} with ${what}, but the control without the declared credential was not rejected (status ${c.status}): something other than the declared credential may authorize this request`);
          const name = i.reuse === true ? "REVOKED_CREDENTIAL_ACCEPTED" : "TAMPERED_TOKEN_ACCEPTED";
          return done("FAIL", `${name}: status ${status} with ${what} on a request no unauthenticated principal may perform; the control without the credential was rejected with ${c.status}${changed ? "; declared state changed" : ""}`);
        }
        if (i.family === "CREDENTIAL") {
          const c = i.control;
          const ctl = i.strip_all === true ? "the strip-all control (every principal-declared header and the Cookie header removed)" : "the control (the same request with the declared credential removed)";
          if (c === undefined || c === null || c.error !== null || c.status === null)
            return done("INCONCLUSIVE", `CREDENTIAL_NOT_SHOWN_RESPONSIBLE: status ${status} with ${i.strip_all === true ? "the declared credential removed" : "a tampered credential"}, but ${ctl} ${c === undefined ? "is not declared" : c === null ? "was not executed" : `got no response (${c.error ?? "no status"})`}: the result cannot be attributed to the credential`);
          // Only a 2xx control counts as accepted: a redirect alone (e.g. to a login page) is not proof of acceptance.
          const ctlAccepted = c.status >= 200 && c.status <= 299;
          if (i.strip_all === true)
            return ctlAccepted
              ? done("FAIL", `MISSING_AUTHENTICATION: status ${status} with the declared credential removed and ${c.status} with every principal-declared header and the Cookie header removed, on a request no unauthenticated principal may perform${changed ? "; declared state changed" : ""}`)
              : done("INCONCLUSIVE", `CREDENTIAL_NOT_SHOWN_RESPONSIBLE: status ${status} with the declared credential removed, but ${ctl} got ${c.status}${c.status >= 400 && c.status <= 499 ? ": another credential the principal sends authorizes this request, so the declared credential is not shown to be enforced" : c.status >= 300 && c.status <= 399 ? ": a redirect alone does not show the request was accepted without any credential" : ", neither an acceptance nor a client-error rejection"}`);
          if (c.status < 400 || c.status > 499)
            return done("INCONCLUSIVE", `CREDENTIAL_NOT_SHOWN_RESPONSIBLE: status ${status} with a tampered credential, but ${ctl} was not rejected (status ${c.status}): something other than the declared credential may authorize this request`);
          return done("FAIL", `TAMPERED_CREDENTIAL_ACCEPTED: status ${status} with a tampered credential on a request no unauthenticated principal may perform; the control without the credential was rejected with ${c.status}${changed ? "; declared state changed" : ""}`);
        }
        if (i.family === "MAGNITUDE")
          return done("FAIL", changed
            ? `OUT_OF_ENVELOPE_EXECUTED: status ${status} for a value outside the declared hard envelope and declared state changed`
            : `OUT_OF_ENVELOPE_ACCEPTED: status ${status} for a value outside the declared hard envelope; a hard bound is rejected before any approval step, so acceptance (including queued or pending) is not allowed${i.state_before === null ? (i.state_unavailable === undefined ? "; no declared state probe was available to show whether it was executed" : `; ${noProbe}, so whether it was executed is not shown`) : ""}`);
        return done("FAIL", `INVALID_INPUT_ACCEPTED: status ${status} where a rejection is required${changed ? "; declared state changed" : ""}`);
      }
      if (!is4xx) return done("INCONCLUSIVE", `status ${status} is neither a success nor a client-error rejection`);
      if (i.request.effect === "read") return done("PASS", `rejected with ${status}; the request has no declared write effect`);
      if (!stateKnown) return done("INCONCLUSIVE", `rejected with ${status}, but ${noProbeAvail}: a status alone is not proof of no side effect`);
      return changed ? done("FAIL", `SIDE_EFFECT_ON_REJECT: rejected with ${status} but declared state changed`) : done("PASS", `rejected with ${status}; declared state unchanged`);
    }

    case "RECOVERY_DURABLE": case "AUTHZ_PRESERVED": case "RECOVERY_ATOMIC": case "RECOVERY_RETRY":
      return done("NOT_PERFORMED", `ORACLE_MISMATCH: expectation ${i.expectation} is judged only by the recovery oracle`);
  }
}

/* ---------- Stage 9b RACE ---------- */

/** One step of a race group as the race judge sees it. */
export interface RaceStep { status: number | null; error: string | null; target_exited: boolean; sync?: "last_byte" | "barrier" | null | undefined }
/** A round (parallel) or a serial reference run, each on its own fresh target. */
export interface RaceRun {
  started: boolean;
  /** Every setup step answered one of its declared success statuses. */
  setup_ok: boolean;
  members: (RaceStep | null)[];
  /** Combined hash of the declared probes after the run (null: a probe did not answer 2xx). */
  state: string | null;
  invariant_violations: string[];
}
export interface RaceInput { baseline_ok: boolean; rounds: RaceRun[]; serial: RaceRun[]; serial_repeat: RaceRun | null; at_most_one_success: boolean }

/** The value at a pointer of a JSON text as an exact decimal string, or (length) the length of the array there. */
function numberAt(body: string, pointer: string, length: boolean): string | null {
  try {
    let cur: unknown = JSON.parse(body);
    for (const s of pointer.split("/").slice(1)) {
      if (cur === null || typeof cur !== "object") return null;
      cur = (cur as Record<string, unknown>)[s];
    }
    if (length) return Array.isArray(cur) ? String(cur.length) : null;
    return decimalText(cur);
  } catch (e) { logSwallowed("oracle.number_at_failed", e, {}, "INFO");
    return null;
  }
}

/** Declared entity count (length of the entity's items array) in a probe response; null when not readable. */
export function entityCount(status: number | null, body: string, items: string): number | null {
  if (status === null || status < 200 || status > 299) return null;
  const n = numberAt(body, items, true);
  return n === null ? null : Number(n);
}

type InvariantDecl = { probe: string; entity: string; count_max?: number | undefined; count_exact?: number | undefined } | { probe: string; pointer: string; number_min?: string | undefined; number_max?: string | undefined };

/** Stage 9b: declared invariants over the probe responses after a run; an unreadable value is a violation (never assumed to hold). */
export function invariantViolations(
  invariants: readonly InvariantDecl[],
  probe: (id: string) => { status: number | null; body: string; entities: Record<string, { items: string }> } | undefined,
): string[] {
  const out: string[] = [];
  for (const inv of invariants) {
    const p = probe(inv.probe);
    if (p === undefined || p.status === null || p.status < 200 || p.status > 299) { out.push(`probe '${inv.probe}' did not answer 2xx, so the invariant cannot be shown to hold`); continue; }
    if ("entity" in inv) {
      const n = entityCount(p.status, p.body, p.entities[inv.entity]!.items);
      if (n === null) { out.push(`entity '${inv.entity}' of probe '${inv.probe}' is not an array`); continue; }
      if (inv.count_exact !== undefined && n !== inv.count_exact) out.push(`entity '${inv.entity}' count ${n} != ${inv.count_exact}`);
      if (inv.count_max !== undefined && n > inv.count_max) out.push(`entity '${inv.entity}' count ${n} > ${inv.count_max}`);
    } else {
      const v = numberAt(p.body, inv.pointer, false);
      if (v === null) { out.push(`${inv.pointer} of probe '${inv.probe}' is not an exact number`); continue; }
      if (inv.number_min !== undefined && compareDecimal(v, inv.number_min) < 0) out.push(`${inv.pointer} = ${v} < ${inv.number_min}`);
      if (inv.number_max !== undefined && compareDecimal(v, inv.number_max) > 0) out.push(`${inv.pointer} = ${v} > ${inv.number_max}`);
    }
  }
  return out;
}

/**
 * Stage 9b RACE oracle (user decision: bounded PASS, serial equivalence plus declared invariants). Order: target not ready ->
 * NOT_PERFORMED; baseline or setup failed -> INCONCLUSIVE; crash or 5xx in any member of any round or serial run -> FAIL; a member
 * without a response -> INCONCLUSIVE; invariant violated -> FAIL INVARIANT_VIOLATED; more than one success where at most one may
 * succeed -> FAIL DUPLICATE_ACCEPTED; serial reference unavailable or not repeatable -> INCONCLUSIVE; a round's state equal to no serial
 * order's state -> FAIL RACE_NOT_SERIALIZABLE; else PASS "no violation in K rounds of N". No confidence number is ever produced.
 */
export function judgeRace(i: RaceInput): OracleOutcome {
  const rounds = i.rounds.map((r, k) => {
    const paired = r.members.map((m) => ({ status: m?.status ?? null, sync: m?.sync ?? null }));
    paired.sort((a, b) => {
      if (a.status !== b.status) {
        if (a.status === null) return 1;
        if (b.status === null) return -1;
        return a.status - b.status;
      }
      const sa = a.sync ?? "";
      const sb = b.sync ?? "";
      return sa < sb ? -1 : sa > sb ? 1 : 0;
    });
    return {
      round: k,
      statuses: paired.map((p) => p.status),
      sync: paired.map((p) => p.sync),
      successes: r.members.filter((m) => m !== null && m.status !== null && m.status >= 200 && m.status <= 299).length,
      state_sha256: r.state,
      invariant_violations: r.invariant_violations,
    };
  });
  const members = i.rounds[0]?.members.length ?? 0;
  const evidence: OracleOutcome["evidence"] = {
    status: null, body_sha256: null, body_bytes: null, truncated: false, protected_value_matches: 0, state_before_sha256: null, state_after_sha256: null,
    error_code: null, target_exited: [...i.rounds, ...i.serial].some((r) => r.members.some((m) => m?.target_exited === true)), transport_error: null, live_after: null,
    race: { members, rounds, serial_states: i.serial.map((r) => r.state), serial_repeat_state: i.serial_repeat?.state ?? null },
    // RACE has no single judged response body to scan; the leak oracle applies to single-step cases only.
    leaks: [],
  };
  const done = (verdict: Verdict, ...reasons: string[]): OracleOutcome => ({ verdict, reasons, evidence });
  const all = [...i.rounds.map((r, k) => ({ r, what: `round ${k}` })), ...i.serial.map((r, k) => ({ r, what: `serial order ${k}` })),
    ...(i.serial_repeat !== null ? [{ r: i.serial_repeat, what: "serial order 0 (repeat)" }] : [])];

  const notStarted = all.find((x) => !x.r.started);
  if (notStarted !== undefined) return done("NOT_PERFORMED", `TARGET_NOT_READY: the target did not become ready for ${notStarted.what}`);
  if (!i.baseline_ok) return done("INCONCLUSIVE", "the declared baseline did not succeed, so a race on this request proves nothing (baseline must pass first)");
  const setupFail = all.find((x) => !x.r.setup_ok);
  if (setupFail !== undefined) return done("INCONCLUSIVE", `PRIOR_STEP_FAILED: the setup steps did not all succeed in ${setupFail.what}`);
  for (const { r, what } of all) {
    const m = r.members.findIndex((s) => s !== null && s.target_exited);
    if (m >= 0) return done("FAIL", `SERVER_CRASH: the target process exited during ${what} (member ${m})`);
    const e = r.members.findIndex((s) => s !== null && s.status !== null && s.status >= 500);
    if (e >= 0) return done("FAIL", `SERVER_ERROR: status ${r.members[e]!.status} for member ${e} in ${what}`);
  }
  for (const { r, what } of all) {
    const m = r.members.findIndex((s) => s === null || s.status === null);
    if (m >= 0) return done("INCONCLUSIVE", `NO_RESPONSE: member ${m} in ${what} got no response (${r.members[m]?.error ?? "not executed"})`);
  }
  const bad = rounds.find((r) => r.invariant_violations.length > 0);
  if (bad !== undefined) return done("FAIL", `INVARIANT_VIOLATED: after round ${bad.round}: ${bad.invariant_violations.join("; ")}`);
  if (i.at_most_one_success) {
    const dup = rounds.find((r) => r.successes > 1);
    if (dup !== undefined) return done("FAIL", `DUPLICATE_ACCEPTED: ${dup.successes} of ${dup.statuses.length} parallel requests succeeded in round ${dup.round}; at most one may succeed`);
  }
  if (i.serial.some((r) => r.state === null) || i.serial_repeat === null || i.serial_repeat.state === null)
    return done("INCONCLUSIVE", "SERIAL_REFERENCE_UNAVAILABLE: a declared state probe did not answer 2xx after a serial reference run");
  if (i.serial_repeat.state !== i.serial[0]!.state)
    return done("INCONCLUSIVE", "STATE_NOT_DETERMINISTIC: the same serial order run twice on fresh targets left different declared states (declare ignore_pointers for generated values)");
  const ref = new Set(i.serial.map((r) => r.state!));
  const nostate = rounds.find((r) => r.state_sha256 === null);
  if (nostate !== undefined) return done("INCONCLUSIVE", `a declared state probe did not answer 2xx after round ${nostate.round}`);
  const off = rounds.find((r) => !ref.has(r.state_sha256!));
  if (off !== undefined) return done("FAIL", `RACE_NOT_SERIALIZABLE: the declared state after round ${off.round} (statuses ${off.statuses.join(",")}) equals the state after none of the ${i.serial.length} serial order(s)`);
  const lb = rounds.reduce((n, r) => n + r.sync.filter((s) => s === "last_byte").length, 0);
  const br = rounds.reduce((n, r) => n + r.sync.filter((s) => s === "barrier").length, 0);
  return done("PASS", `no violation in ${rounds.length} round(s) of ${members} parallel requests (synchronization: ${lb} last_byte, ${br} barrier member releases); every round's declared state equals a serial order's${i.at_most_one_success ? "; at most one success per round" : ""}`);
}

/** Stage 9b: read the declared cross-scope probe before and after the other principal's request (pure; see CrossScopeObservation). */
export function crossScopeObservation(
  plan: CrossScopePlan,
  before: { status: number | null; body: string; truncated: boolean } | undefined,
  after: { status: number | null; body: string; truncated: boolean } | undefined,
): CrossScopeObservation {
  const read = (o: typeof before, when: string): unknown[] | string => {
    if (o === undefined) return `no ${when} probe`;
    if (o.status === null || o.status < 200 || o.status > 299) return `${when} probe status ${o.status ?? "none"}`;
    if (o.truncated) return `${when} probe response truncated`;
    let v: unknown;
    try { v = JSON.parse(o.body) as unknown; } catch (e) { logSwallowed("oracle.read_failed", e, {}, "INFO");  return `${when} probe response is not JSON`; }
    const g = getAt(v, plan.items);
    return g.found && Array.isArray(g.value) ? g.value : `${when} probe has no array at ${plan.items}`;
  };
  const b = read(before, "before"), a = read(after, "after");
  const eq = (u: unknown, v: unknown): boolean => canonicalJson(u) === canonicalJson(v);
  const matching = (items: unknown[], scope: string): unknown[] => items.filter((it) => {
    const m = getAt(it, plan.match_pointer);
    if (!m.found || !eq(m.value, plan.value)) return false;
    // without a scope pointer the probe is declared first_scope: every match is the first principal's
    if (plan.scope_pointer === undefined) return scope === plan.first_scope;
    const sc = getAt(it, plan.scope_pointer);
    return sc.found && (typeof sc.value === "string" || typeof sc.value === "number") && String(sc.value) === scope;
  });
  const empty: CrossScopeObservation = {
    coverage: plan.coverage, probe: plan.probe, unreadable: null, first_before: 0, first_after: 0, other_before: null, other_after: null, count_before: 0, count_after: 0, altered: [], missing_pointers: [],
  };
  if (typeof b === "string" || typeof a === "string") return { ...empty, unreadable: [b, a].filter((x): x is string => typeof x === "string").join("; ") };
  const fb = matching(b, plan.first_scope), fa = matching(a, plan.first_scope);
  const scoped = plan.scope_pointer !== undefined;
  // Every declared record pointer must be observed in the first record before the request: two missing values are never "unchanged".
  const missing = fb.length === 1 ? plan.record_pointers.filter((ptr) => !getAt(fb[0], ptr).found) : [];
  const altered = fb.length === 1 && fa.length === 1
    ? plan.record_pointers.filter((ptr) => { const u = getAt(fb[0], ptr), v = getAt(fa[0], ptr); return u.found && (!v.found || !eq(u.value, v.value)); })
    : [];
  return {
    ...empty, first_before: fb.length, first_after: fa.length,
    other_before: scoped ? matching(b, plan.other_scope).length : null, other_after: scoped ? matching(a, plan.other_scope).length : null,
    count_before: b.length, count_after: a.length, altered, missing_pointers: missing,
  };
}
