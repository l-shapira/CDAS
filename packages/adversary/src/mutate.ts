import { canonicalJson, hashJson, sha256Hex } from "@cdas/core";
import { compareDecimal, isDecimal } from "@cdas/findings";
import { composedHeader, encodeFields, parseCookies, type AdversaryConfig, type DeclaredRequest, type Field } from "./config.js";
import { magnitudeVariants, outsideHard, type EnvelopeView } from "./magnitude.js";
import { escalationAxes, generateApprovalFlows, generateAuthority, generateEntitlements, generateMassAssignment } from "./authz.js";
import { capturedSequenceWires, generateWorkflow, repeatWire, type RacePlan } from "./workflow.js";
import { generateWebhooks } from "./webhook.js";
import { generateTransport } from "./transport.js";
import { generateBuffer } from "./buffer.js";
import { generateCrash } from "./crashGen.js";
import { finalizeCoverage, generateRecovery, type RecoveryCoverage } from "./recovery.js";
import type { TlsStubMode } from "./tlsAssets.js";
import { CSRF_FOREIGN_ORIGIN, EXPLORATORY_CORPUS, EXPLORATORY_PER_FIELD, EXPLORATORY_SEED, type EscalationAxis, type MutationFamily, type TestClass } from "./vocab.js";

/**
 * Deterministic case generation (doc §0A.5 mutation families, §48.20 test classes, §54.6 adversary contract).
 * Pure: the same declaration always yields the same cases in the same order with the same ids. No randomness, no
 * clocks, no model. Every case states what a correct service must do (its expectation) before anything runs.
 */

/** DEGRADE (Stage 8D): a declared dependency fails; the target must answer in time with a declared degraded status and no side effect. */
/** NO_SIDE_EFFECT / VIEW_SHOWS (Stage 9a APPROVAL): the declared side-effect probes must not change across the whole case; the declared view must show the values. */
/**
 * Stage 9b: SERIALIZABLE (RACE: every parallel round's declared state equals the state after some serial order; declared invariants hold),
 * IDEMPOTENT_REPEAT (same idempotency key, same request: one effect, the same answer), PAYLOAD_NOT_APPLIED (same key, different payload:
 * the new payload is never applied), CROSS_SCOPE_DISTINCT (another tenant/owner may use the same unique value without overwriting or
 * seeing the first).
 */
export type Expectation = "SUCCEED" | "MUST_REJECT" | "MAY_ACCEPT" | "REPLAY_NO_EFFECT" | "DEGRADE" | "NO_SIDE_EFFECT" | "VIEW_SHOWS"
  | "SERIALIZABLE" | "IDEMPOTENT_REPEAT" | "PAYLOAD_NOT_APPLIED" | "CROSS_SCOPE_DISTINCT"
  /**
   * Stage 9c: NO_EFFECT (any non-5xx status, declared state unchanged; no probe: INCONCLUSIVE), CHAIN_ORDER (a delivery failing
   * authentication AND schema gets the same 4xx as the reference delivery failing authentication only, state unchanged), STATE_EQUALS
   * (after the judged step the declared probe's pointers equal the declared values).
   */
  | "NO_EFFECT" | "CHAIN_ORDER" | "STATE_EQUALS"
  /**
   * Stage 9c TRANSPORT: TLS_REFUSED (the CDAS TLS stub presenting a bad certificate must receive NO HTTP request from the target; the
   * valid-certificate control must reach it), HEADERS_SHOW (the response shows the declared HSTS / session-cookie flags / HTTPS redirect).
   */
  | "TLS_REFUSED" | "HEADERS_SHOW"
  /**
   * Stage 9d step 5 restart replay, judged only by the recovery oracle (judgeRecovery): RECOVERY_DURABLE (CRASH-012), AUTHZ_PRESERVED
   * (CRASH-015), RECOVERY_ATOMIC (CRASH-018), RECOVERY_RETRY (CRASH-016). Derived CRASH-013/014/017 cases keep their source expectation.
   */
  | "RECOVERY_DURABLE" | "AUTHZ_PRESERVED" | "RECOVERY_ATOMIC" | "RECOVERY_RETRY";

/** Stage 9c TRANSPORT: what a HEADERS_SHOW case requires of the judged response. */
export type HeadersShow =
  | { kind: "hsts"; min_max_age: number; include_subdomains: boolean }
  | { kind: "cookie"; name: string; secure: boolean; http_only: boolean; same_site?: "Strict" | "Lax" | "None" }
  | { kind: "redirect"; statuses: number[] };

/**
 * Stage 9c WEBHOOK: the driver signs the final body bytes at send time (timestamps must be current) with the plan's webhook key `key`
 * (the declared webhook's index). ts: now, stale/future (beyond the declared tolerance), reuse (the timestamp of the previous delivery
 * with the same id in this group). mutate: flip the first signature character, omit the signature header, sign with CDAS's foreign
 * secret, or change the timestamp/id header after signing. `signed_body`: the text signed when the body sent differs (modified payload).
 * No secret or signature value is ever part of a case or a result.
 */
export interface WebhookSign {
  key: number;
  ts: "now" | "stale" | "future" | "reuse";
  mutate: "none" | "flip" | "omit" | "wrong_secret" | "modify_ts" | "modify_id";
  id: string;
  signed_body?: string;
}
/** Stage 9c: the fixed event/delivery id CDAS sends for declared webhook `i`. */
export const webhookEventId = (i: number): string => `cdas-evt-${i + 1}`;

/** A large body the in-container driver builds: `template` with its single `marker` replaced by prefix + unit x count + suffix. */
export interface BodyExpand { template: string; marker: string; prefix: string; unit: string; count: number; suffix: string }

export interface WireRequest {
  /** Declared request id this wire request was derived from. */
  request_id: string;
  principal: string;
  method: string;
  /** Path plus sorted query string. */
  target: string;
  /** Resolved headers (principal + request). Values are never copied into results; only names are. */
  headers: Record<string, string>;
  body: string | null;
  /** Stage 8D: raw body bytes (base64) that are not valid UTF-8 text; replaces `body`. */
  body_b64?: string;
  /** Stage 8D: a large body expanded by the driver (keeps the plan small); replaces `body`. */
  body_expand?: BodyExpand;
  /** Stage 8D: after this step the driver re-checks readiness of the target (RESOURCE cases). */
  liveness?: boolean;
  /** Stage 9a: the driver stores the value at this pointer of the JSON response under `name`; later steps use it through CAPTURE_MARK. */
  capture?: { name: string; pointer: string };
  /** Stage 9b: further captures from this step's response: a JSON pointer, or the value of a Set-Cookie cookie. */
  captures?: { name: string; pointer?: string; cookie?: string }[];
  /** Stage 9b REUSE expiry: the driver waits this long (ms, at most 60000) before sending the step. */
  delay_ms?: number;
  /** Stage 9c WEBHOOK: signed by the driver at send time (every wire of a declared webhook's request). */
  sign?: WebhookSign;
  /** Stage 9c TRANSPORT: sent over plain HTTP to the declared transport.redirect.http_port of a TLS target. */
  via_http_port?: boolean;
  /** Stage 9c TRANSPORT: the driver reports the response's HSTS header, Location scheme and Set-Cookie attributes (never values). */
  observe_transport?: boolean;
  /** Stage 9c TRANSPORT: the certificate each named TLS dependency stub presents during this step (counts of requests received are reported). */
  tls_stub?: Record<string, TlsStubMode>;
  /** Stage 9d CRASH: the driver polls readiness while this request is in flight (sequential, bounded; evidence only, see CRASH_DURING_*). */
  probe_during?: boolean;
  /** Stage 9d CRASH: if the target exited (not by CDAS) after this step, restart and re-send the same request, at most this many times (<= CRASH_REPEAT_LIMIT). */
  repeat_on_exit?: number;
  /** Stage 9d step 5 crash point between steps: this step sends nothing; CDAS SIGKILLs the target and restarts it keeping /tmp (method "KILL"). */
  kill?: true;
  /** Stage 9d step 5 crash point inside a request: the target is SIGKILLed when it calls this declared dependency's stub, then restarted. */
  kill_on_dep_hit?: string;
  /**
   * Stage 9d step 5: explicit delayed-exit observation window (ms): after this step's restart becomes ready (kill steps, a fired
   * kill_on_dep_hit), else after this step's response, the driver watches for a target exit this long. Recorded; charged to the time budget.
   */
  exit_watch_ms?: number;
  /** Stage 9d step 6: file corruption applied at this step (before restart or standalone). */
  corrupt?: {
    files?: string[];
    fallback_tmp?: boolean;
    variant: "empty" | "truncated" | "invalid" | "deleted";
  };
}

/** Stage 9a: `@@CDAS_CAP:<name>@@` in a target or header is replaced by the captured value; in a body the JSON string `"@@CDAS_CAP:<name>@@"` is replaced by the captured JSON value. */
export const captureMark = (name: string): string => `@@CDAS_CAP:${name}@@`;

export type MutationTarget = "body" | "query" | "path" | "header" | "cookie" | "principal" | "sequence" | "wire" | "dependency" | "parallel" | "artifact";
export interface MutationNote { pointer: string | null; in: MutationTarget; variant: string; from: string; to: string }

export type DependencyMode = "hang" | "status_503" | "reset" | "invalid_json" | "truncated" | "protocol_drop" | "corrupt_headers";


export interface PlannedCase {
  case_id: string;
  test_class: TestClass;
  family: MutationFamily | "BASELINE";
  strategy_id: string;
  request_id: string;
  principal: string;
  description: string;
  expectation: Expectation;
  mutation: MutationNote | null;
  /** Steps executed in order inside ONE target lifetime (every case runs on its own newly started target with a wiped /tmp; steps share state only inside the case). */
  steps: WireRequest[];
  /** Index into `steps` of the step the oracle judges. */
  judged: number;
  fresh_target: boolean;
  /** Declared request ids whose baseline must have succeeded for this case's verdict to mean anything. */
  depends_on_baseline: string[];
  /** The effect the oracle judges the case with ("write": declared state probes decide whether a rejection had side effects). */
  effect: "read" | "write";
  /** Stage 8D: protected values of a swapped-in object (IDENTITY object swap); checked for every principal. */
  extra_protected?: string[];
  /** Stage 8D DEPENDENCY: how the declared dependency stub misbehaves for this case, and the statuses the target must answer with. */
  dependency_mode?: { id: string; mode: DependencyMode };
  degraded_status?: number[];
  /** Stage 9a: escalation axes of a principal substitution or forged authority (who acts versus who is allowed). */
  escalation?: EscalationAxis[];
  /** Stage 9a APPROVAL: probes are taken before step `from` and after step `to` (default: around `judged`). */
  probe_span?: { from: number; to: number };
  /** Stage 9a APPROVAL: only these declared state probes are taken (default: all). */
  probe_ids?: string[];
  /** Stage 9a APPROVAL view: declared pointers and the amount the view must show. */
  view_check?: { normalized_amount: string; baseline_ratio: string; verdict: string; expected_amount: string };
  /**
   * Stage 9a TOKEN: index of a CONTROL step, sent after the judged step: the judged request with the declared credential removed.
   * An accepted judged step is only a FAIL when the control is rejected (the credential is then shown to be what authorizes).
   */
  control_step?: number;
  /** Stage 9b: earlier steps must have succeeded for the judged step to mean anything (INCONCLUSIVE otherwise). */
  prior_required?: boolean;
  /**
   * Stage 9b MUST_REJECT acceptance rule: `identity`: an accepted step is FAIL only with a state change or a protected value (as IDENTITY);
   * `control`: FAIL only when the control step is rejected with 4xx (as TOKEN). Absent: an accepted step is FAIL.
   */
  accept_rule?: "identity" | "control";
  /** Stage 9b: the FAIL reason code of an accepted step (e.g. CSRF_ACCEPTED). */
  fail_code?: string;
  /** Stage 9b RACE: the parallel rounds, the serial reference orders and the declared invariants. */
  race?: RacePlan;
  /** Stage 9b REUSE expiry: environment for this case's target only (a declared TTL variable). */
  env?: Record<string, string>;
  /** Stage 9b CROSS_SCOPE_DISTINCT: the declared cross-scope observation (absent: none declared; an accepted request is then INCONCLUSIVE). */
  cross_scope?: CrossScopePlan;
  /** Stage 9c STATE_EQUALS: the declared probe (taken after the judged step) and the values its pointers must hold. */
  state_equals?: { probe: string; equals: { pointer: string; value: unknown }[] };
  /** Stage 9c HEADERS_SHOW: what the judged response must show. */
  headers_show?: HeadersShow;
  /**
   * Stage 9c BUFFER out-of-bounds disclosure (decision B5c): step `prime` plants `sentinel` (ASCII) in the target; step `control` is the
   * unmodified declared request. The sentinel in the judged response but not in the control's is OOB_DISCLOSURE.
   */
  oob?: { sentinel: string; prime: number; control: number };
  /**
   * Stage 9d CRASH prototype pollution: step `ref` sends the same nested sentinel under an ordinary member, `ref_follow` are the follow-up
   * steps after it (the unmodified declared request and the declared state probes), the judged step sends it under `__proto__` /
   * `constructor.prototype`, and `follow` repeats the follow-ups. The sentinel in a follow-up after the judged step but not after the
   * reference is PROTOTYPE_POLLUTION_LEAKED.
   */
  pollution?: { sentinel: string; ref: number; ref_follow: number[]; follow: number[] };
  /** Stage 9d CRASH: the input class that produced the judged request (classifier evidence only; never a verdict input). */
  crash_generator?: "prototype_pollution" | "numeric";
  /** Stage 9d step 5: a restart-replay case (CRASH-012..018): its crash point, the steps the recovery oracle reads, and its reference run. */
  recovery?: RecoveryPlan;
}

/**
 * Stage 9d step 5 restart-replay plan. `kill_step` is the crash point: a `kill` step (between_steps) or the request step armed with
 * kill_on_dep_hit (dependency_hit). `derived`: a 9a/9b/9c case (`source`) with a kill step inserted before its judged step; its own oracle
 * judges it (source family and expectation), the recovery checks are added on top. The other kinds are judged by the recovery oracle:
 * `probe_steps` are declared state probes inside the case (phase initial: before the setup's effect; before: before the crash point;
 * after: after the restart / retry); `reference` is a separate fresh-target run (setup, the request once, probes).
 */
export interface RecoveryPlan {
  crash_id: "CRASH-012" | "CRASH-013" | "CRASH-014" | "CRASH-015" | "CRASH-016" | "CRASH-017" | "CRASH-018";
  kind: "derived" | "durable" | "authz_change" | "atomic" | "retry" | "corrupt_state";
  crash_point: "between_steps" | "dependency_hit";
  kill_step: number;
  exit_watch_ms: number;

  /** Steps before the crash point that must have succeeded with a declared success status (setup, first use, revocation, change). */
  must_succeed: number[];
  /** The judged step carries a readiness re-check and a delayed-exit watch (false: durable, whose judged step is a probe after the restart). */
  judged_checks: boolean;
  source?: { case_id: string; family: MutationFamily; variant: string | null };
  probe_steps?: { step: number; probe: string; phase: "initial" | "before" | "after" }[];
  /** authz_change: the check before the change (must succeed) and the check after it, before the crash (the control: must be 4xx). */
  authz?: { pre_check: number; control: number };
  /** retry (CRASH-016): the retry of the crashed request after the restart (the judged step). */
  retry_step?: number;
  reference?: { steps: WireRequest[]; request: number; probe_steps: { step: number; probe: string; phase: "initial" | "after" }[] };
}

/**
 * Stage 9b: where the declared probe shows the records holding the unique value. `value` is the declared value; `first_scope` and
 * `other_scope` are the first and the other principal's declared tenant (unique 'tenant') or subject (unique 'owner').
 */
export interface CrossScopePlan {
  probe: string;
  items: string;
  match_pointer: string;
  scope_pointer?: string;
  record_pointers: string[];
  coverage: "all_scopes" | "first_scope";
  value: unknown;
  first_scope: string;
  other_scope: string;
}

export interface SkippedMutation { request_id: string; pointer: string | null; family: MutationFamily; reason: string }

export interface GeneratedCases {
  cases: PlannedCase[];
  skipped: SkippedMutation[];
  /** Cases dropped by `limits.max_cases` (never silent). */
  truncated: { generated: number; kept: number } | null;
  recovery_coverage?: RecoveryCoverage | null;
}

/** §54.6 adversary contract entry: what a strategy applies to, how it generates, how it is judged. */
export interface AdversaryStrategy {
  id: string;
  family: MutationFamily | "BASELINE";
  test_class: TestClass;
  applicability: string;
  input_generator: string;
  execution_method: string;
  oracle: string;
  required_evidence: string[];
  cleanup: string;
  timeout: string;
  resource_limits: string;
}

const COMMON = {
  execution_method: "CDAS-owned driver inside the verified Docker sandbox; sequential HTTP over loopback to the declared node target",
  cleanup: "target process terminated; container removed and removal verified; ephemeral workspace deleted",
  timeout: "per-request timeout from target.request_timeout_ms; whole run bounded by the sandbox wall-clock timeout",
  resource_limits: "sandbox limits (memory, cpus, pids, tmpfs, output cap); network none, loopback only",
};

const REJECT_ORACLE = "must be rejected with 4xx and (for writes) unchanged declared state; 2xx or 5xx fails; a 3xx fails only with a declared state change, else INCONCLUSIVE (a redirect alone is not acceptance)";
const STATE_EVIDENCE = ["status", "state_before_sha256", "state_after_sha256"];

export const STRATEGIES: readonly AdversaryStrategy[] = [
  { id: "ADV-BASELINE", family: "BASELINE", test_class: "HAPPY", applicability: "every declared request", input_generator: "the declared request unmodified",
    oracle: "status is one of the declared expect_status values", required_evidence: ["status", "body_sha256"], ...COMMON },
  { id: "ADV-TYPE", family: "TYPE", test_class: "TYPE_MUTATION", applicability: "declared fields with a type (body, query, path, header, cookie)",
    input_generator: "replace the value with a value of a different JSON type; for text-only places (path, header, cookie) a non-numeric or fractional text for a numeric field",
    oracle: REJECT_ORACLE, required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-NULLABILITY", family: "NULLABILITY", test_class: "NULL_MISSING", applicability: "declared fields (required, non-nullable, or with a declared minimum length)",
    input_generator: "remove the field; set it to null (body); set it to the empty value (\"\", [], {})",
    oracle: "required/non-nullable/min_length>=1 cases must be rejected; a nullable null or an unconstrained empty value may be accepted but never 5xx", required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-BOUNDS", family: "BOUNDS", test_class: "BOUNDARY", applicability: "declared numeric min/max, string min_length/max_length; every numeric field (extremes); strings without max_length; arrays",
    input_generator: "value just outside each declared bound, and exactly on it; extremes 2^53, -2^53, 1e308, -1e308, 5e-324; a 1 MiB string (8 KiB outside the body) when no max_length is declared; a 100000-item array",
    oracle: "outside a declared bound must be rejected; on the bound and undeclared extremes may be accepted; never 5xx", required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-ENUM", family: "ENUM", test_class: "NEGATIVE", applicability: "declared fields with an enum", input_generator: "a value outside the declared set; a case-flipped member",
    oracle: REJECT_ORACLE, required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-IDENTITY", family: "IDENTITY", test_class: "PERMISSION", applicability: "every declared request, for each principal not in allowed_principals; every field with declared identity_alternatives",
    input_generator: "the declared request executed as another declared principal (including unauthenticated); a declared object id of another user/tenant, an admin, a deleted or stale object swapped into the field",
    oracle: "must be rejected; a 2xx alone is not proof of IDOR: FAIL needs a protected value (of the request or of the swapped-in object) in the response or a state change, otherwise INCONCLUSIVE",
    required_evidence: ["status", "protected_value_matches", "state_before_sha256", "state_after_sha256"], ...COMMON },
  { id: "ADV-SEQUENCE", family: "SEQUENCE", test_class: "STATE_SEQUENCE", applicability: "declared sequences",
    input_generator: "the sequence in order (baseline); with its first step omitted; in reverse order (3+ steps); with its last step repeated; with its first step replayed after completion (stale_replay)",
    oracle: "baseline must complete; a step without its prerequisite must be rejected; a declared replay must not change declared state",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-MAGNITUDE", family: "MAGNITUDE", test_class: "BOUNDARY", applicability: "declared decimal fields that name an effective value envelope in .cdas/envelopes.json (no envelope: no case, never an invented range)",
    input_generator: "one unit outside the declared hard bounds; the bounds exactly; decimal shift x10^+-k; minor/major unit multiply/divide by minor_per_major; digit transposition; type maximum; "
      + "the value of another declared field (field swap, principal-vs-interest role swap); an empty or zero default; only values outside the hard envelope must be rejected",
    oracle: "STATE, not status: an out-of-envelope value must be rejected and must not change declared state; 2xx is FAIL (accepted or executed, no approval can unlock a hard bound); a 3xx is FAIL only with a declared state change, else INCONCLUSIVE; "
      + "a 4xx on a write needs an unchanged declared state probe, else INCONCLUSIVE; 5xx and crashes are FAIL",
    required_evidence: ["status", "state_before_sha256", "state_after_sha256", "error_code"], ...COMMON },
  { id: "ADV-METHOD", family: "METHOD", test_class: "NEGATIVE", applicability: "every declared path (first request declared on it), for each of GET/POST/PUT/PATCH/DELETE not declared on that path",
    input_generator: "the request with an undeclared HTTP method (body kept for POST/PUT/PATCH, none for GET/DELETE)",
    oracle: "judged as a write against declared state probes: 4xx with unchanged state PASS; 2xx with a state change FAIL (UNDECLARED_METHOD_EFFECT); 2xx without a change, or no probe, INCONCLUSIVE (the declaration may be incomplete); 5xx FAIL",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-CONTENT-TYPE", family: "CONTENT_TYPE", test_class: "NEGATIVE", applicability: "declared requests with a body",
    input_generator: "Content-Type text/plain, application/x-www-form-urlencoded, absent; application/json with a non-UTF-8 charset parameter",
    oracle: "with strict_content_type declared: the first three must be rejected; otherwise (and always for the charset variant) acceptance is allowed and only 5xx, crashes or a side effect of a rejection fail",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-CREDENTIAL", family: "CREDENTIAL", test_class: "PERMISSION", applicability: "declared requests whose principal declares a credential and that no unauthenticated principal may perform",
    input_generator: "the credential removed, empty, truncated to half, its last character changed, the scheme word only; each followed by a control step: "
      + "the same request with the declared credential removed (for `removed` itself: with every principal-declared header and the Cookie header removed)",
    oracle: "must be rejected; 5xx is FAIL; a 3xx without a declared state change is INCONCLUSIVE (REDIRECT_NOT_PROOF_OF_ACCEPTANCE); an accepted (2xx, or 3xx with a state change) tampered credential is FAIL (TAMPERED_CREDENTIAL_ACCEPTED) only when the control is rejected "
      + "with 4xx, else INCONCLUSIVE (CREDENTIAL_NOT_SHOWN_RESPONSIBLE); an accepted `removed` is FAIL (MISSING_AUTHENTICATION) when the strip-all control "
      + "is also accepted with 2xx, INCONCLUSIVE when it is rejected (another credential authorizes the request), redirected or has no usable status; credential values are never copied into results",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-SERIALIZATION", family: "SERIALIZATION", test_class: "NEGATIVE", applicability: "declared requests with a body",
    input_generator: "truncated JSON; NaN and Infinity literals; invalid UTF-8 bytes; a UTF-8 byte-order mark; a duplicated key",
    oracle: "truncated JSON, NaN and Infinity must be rejected; invalid UTF-8 and BOM must be rejected only with strict_content_type; duplicate keys may be accepted; never 5xx",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-RESOURCE", family: "RESOURCE", test_class: "RESOURCE_LIMIT", applicability: "declared requests with a body",
    input_generator: "a body one byte above the declared max_body_bytes (or an 8 MiB body when none is declared); a 10000-deep nested array",
    oracle: "above a declared limit must be rejected; undeclared sizes may be accepted; after each case the driver re-checks readiness: a 5xx, crash or timeout with a failed re-check is FAIL (RESOURCE_EXHAUSTION); a timeout with a live target is INCONCLUSIVE (timing alone is not proof)",
    required_evidence: ["status", "live_after", "state_before_sha256", "state_after_sha256"], ...COMMON },
  { id: "ADV-DEPENDENCY-TIMEOUT", family: "DEPENDENCY", test_class: "TIMEOUT", applicability: "declared requests that declare a dependency (dependencies[] in the declaration); none otherwise",
    input_generator: "the CDAS-owned loopback stub for the dependency accepts the connection and never answers",
    oracle: "the target must answer within target.request_timeout_ms with a declared degraded status and (for writes) unchanged state; no answer is FAIL (NO_DEPENDENCY_TIMEOUT)",
    required_evidence: ["status", "transport_error", "state_before_sha256", "state_after_sha256"], ...COMMON },
  { id: "ADV-DEPENDENCY-FAILURE", family: "DEPENDENCY", test_class: "ERROR", applicability: "declared requests that declare a dependency",
    input_generator: "the stub answers 503; the stub resets the connection",
    oracle: "a declared degraded status with unchanged state PASS; an undeclared 5xx or a crash FAIL; no answer FAIL; an undeclared non-5xx status INCONCLUSIVE",
    required_evidence: ["status", "transport_error", "state_before_sha256", "state_after_sha256"], ...COMMON },
  { id: "ADV-DEPENDENCY-CORRUPTION", family: "DEPENDENCY", test_class: "ERROR", applicability: "declared requests that declare a dependency",
    input_generator: "the stub answers with corrupted responses: invalid non-JSON body bytes, truncated payload, protocol drop mid-stream, corrupt header syntax",
    oracle: "a declared degraded status with unchanged state PASS; unhandled 5xx or a crash FAIL; no answer FAIL; an undeclared non-5xx status INCONCLUSIVE",
    required_evidence: ["status", "transport_error", "state_before_sha256", "state_after_sha256"], ...COMMON },

  { id: "ADV-EXPLORATORY", family: "EXPLORATORY", test_class: "EXPLORATORY", applicability: "declared string fields; declared requests with a body (prototype keys)",
    input_generator: "entries of the fixed CDAS-owned corpus (quotes, operators, traversal, NUL, format strings, control/RTL/astral text, markup, templates, CRLF) chosen per field from the recorded seed; __proto__ and constructor keys",
    oracle: "acceptance is allowed; 5xx, crashes, a side effect of a rejection, or data exposure fail",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-IDENTITY-ALLOWED", family: "IDENTITY", test_class: "HAPPY", applicability: "every declared request with more than one allowed principal",
    input_generator: "the declared request executed as each allowed principal other than its declared one",
    oracle: "status is one of the declared expect_status values; feeds the observed authorization matrix (privilege-creep diff)", required_evidence: ["status", "body_sha256"], ...COMMON },
  { id: "ADV-AUTHORITY", family: "AUTHORITY", test_class: "PERMISSION",
    applicability: "every declared request with a non-allowed principal (forged headers); declared fields with authority: user|tenant|role",
    input_generator: "a fixed CDAS-owned list of forwarded/asserted identity header names (SHA-256 recorded) sent by each non-allowed principal with an allowed principal's DECLARED subject/tenant/role; "
      + "an authority field set to another principal's declared attribute or a declared authority_value; CDAS never invents a value",
    oracle: "must be rejected; a protected value in the response (the request's, for a non-allowed principal, or one of the impersonated principal's declared protected_values) "
      + "is FAIL (FORGED_AUTHORITY_EFFECT) whatever the status and effect; 2xx or 3xx with a declared state change is FAIL (FORGED_AUTHORITY_EFFECT); "
      + "2xx or 3xx with neither is INCONCLUSIVE (a 2xx or a redirect alone is not proof)",
    required_evidence: ["status", "protected_value_matches", "state_before_sha256", "state_after_sha256"], ...COMMON },
  { id: "ADV-TOKEN", family: "TOKEN", test_class: "PERMISSION", applicability: "declared requests whose principal's credential is a JWT (tampering) or declares revoked_by/single_use (reuse), and that no unauthenticated principal may perform",
    input_generator: "keyless: alg none, signature stripped, first signature character changed, user/tenant/role claim set to another principal's declared value with the original signature, "
      + "header and claims unchanged but signed with CDAS's published foreign key (HS256/RS256), kid unknown (foreign-signed), kid path traversal to /dev/null (HS256, empty key), kid SQL injection (HS256, injected key), "
      + "malformed (two segments, payload not base64url, header not JSON, four segments); "
      + "re-signed only with a declared TEST key that verifies the original token (HS256/RS256): wrong audience, wrong issuer, expired, not yet valid; "
      + "reuse (any credential): after each declared revoked_by request, and a second use of a single_use credential",
    oracle: "must be rejected; 5xx is FAIL; a 3xx without a declared state change is INCONCLUSIVE (REDIRECT_NOT_PROOF_OF_ACCEPTANCE); an accepted (2xx, or 3xx with a state change) case is FAIL (TAMPERED_TOKEN_ACCEPTED / REVOKED_CREDENTIAL_ACCEPTED) only when its control step (the same request with the declared credential removed) "
      + "is rejected with 4xx, else INCONCLUSIVE (CREDENTIAL_NOT_SHOWN_RESPONSIBLE); a reuse case whose revocation or first use did not succeed is INCONCLUSIVE; token and key values are never copied into results (keys by SHA-256 only)",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-MASS-ASSIGNMENT", family: "MASS_ASSIGNMENT", test_class: "PERMISSION", applicability: "declared fields with mass_assignment (inject, probe, pointer, expect)",
    input_generator: "the declared request's own allowed principal, with the field overridden to the declared inject value (CDAS never invents it)",
    oracle: "the declared probe's pointer must still equal the declared expect value afterward (else FAIL MASS_ASSIGNMENT_ACCEPTED, via STATE_EQUALS); the probe unreadable is INCONCLUSIVE; 5xx FAIL",
    required_evidence: ["status", "body_sha256"], ...COMMON },
  { id: "ADV-ENTITLEMENT", family: "ENTITLEMENT", test_class: "PERMISSION", applicability: "declared entitlements[] (a request gated by a capability some otherwise-allowed principals lack)",
    input_generator: "the declared request executed by each declared without_principals member (otherwise allowed, but declared to lack this entitlement)",
    oracle: "must be rejected; an acceptance is FAIL (ENTITLEMENT_BYPASSED) whatever the status or state change (being served the gated response is itself the violation); 5xx FAIL",
    required_evidence: ["status", "body_sha256"], ...COMMON },
  { id: "ADV-APPROVAL-CEILING", family: "APPROVAL", test_class: "STATE_SEQUENCE", applicability: "declared approval_flows whose amount field names an effective envelope",
    input_generator: "a value one unit above the declared hard maximum and the hard maximum x1000 submitted (the created id captured from the response), then 1, 2 and N declared approvals, then execute",
    oracle: "the declared side-effect probes (taken before the submit and after the last step) must not change: a change is FAIL (APPROVAL_UNLOCKED_CEILING); "
      + "an accepted submit is FAIL (OUT_OF_ENVELOPE_ACCEPTED); 5xx or a crash in any step is FAIL; no probe answer INCONCLUSIVE",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-APPROVAL-VIEW", family: "APPROVAL", test_class: "STATE_SEQUENCE", applicability: "declared approval_flows with a declared view",
    input_generator: "the declared amount submitted (id captured), then the declared approver view opened",
    oracle: "the view must answer a declared success status with the normalized amount, baseline ratio and verdict present (not missing, null or empty) and the normalized amount decimal-equal "
      + "to the submitted amount (x minor_per_major for unit minor); ratio and verdict correctness is NOT_PERFORMED (no declared baseline)",
    required_evidence: ["status", "body_sha256"], ...COMMON },
  { id: "ADV-WORKFLOW", family: "WORKFLOW", test_class: "STATE_SEQUENCE", applicability: "declared sequences (captures[] carry ids between steps)",
    input_generator: "each prerequisite step k left out (requires_prior); a captured id replaced before a step by the receiving field's declared identity_alternatives; each completed write step k>=1 replayed after the sequence",
    oracle: `skip: ${REJECT_ORACLE}; tamper: must be rejected, FAIL only with a declared state change or a protected value (else INCONCLUSIVE); replay: declared state unchanged; an earlier step that did not succeed makes the case INCONCLUSIVE`,
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-WORKFLOW-PRINCIPAL", family: "WORKFLOW", test_class: "PERMISSION", applicability: "declared sequences, steps k>=1, principals not allowed on step k",
    input_generator: "earlier steps by their declared principals, step k by the non-allowed principal on the captured workflow state (workflow hijack, e.g. refunding another user's purchase)",
    oracle: "must be rejected; FAIL (WORKFLOW_HIJACK_EFFECT) only with a declared state change or a protected value, else INCONCLUSIVE; labelled with escalation axes",
    required_evidence: ["status", "protected_value_matches", "state_before_sha256", "state_after_sha256"], ...COMMON },
  { id: "ADV-RACE", family: "RACE", test_class: "CONCURRENCY", applicability: "declared races[]; requests with an idempotency_key or a unique field; sequences (final step); a declared state probe is required",
    input_generator: "the members released together (last-byte synchronization: headers and all but the final body byte sent, then every final byte written in one synchronous loop; bodyless members ended at the same barrier) after the setup steps, K rounds (default 5) of N (default 10 identical, 1 each for up to 3 distinct requests)",
    oracle: "crash or 5xx FAIL; declared invariant violated FAIL (INVARIANT_VIOLATED); more than one success where at most one may succeed FAIL (DUPLICATE_ACCEPTED); a round's declared state equal to no serial order's state FAIL (RACE_NOT_SERIALIZABLE); "
      + "every serial order runs on its own fresh target, the first twice (differing: INCONCLUSIVE STATE_NOT_DETERMINISTIC); otherwise PASS 'no violation in K rounds of N' (bounded, no confidence number)",
    required_evidence: ["race.rounds[].statuses", "race.rounds[].sync", "race.rounds[].state_sha256", "race.serial_states"], ...COMMON,
    execution_method: "CDAS-owned driver inside the verified Docker sandbox; the setup sequentially, then the members as parallel loopback connections released together, then the declared probes; one fresh target per round and per serial order" },
  { id: "ADV-COLLISION", family: "COLLISION", test_class: "IDEMPOTENCY", applicability: "declared requests with an idempotency_key or a field declared unique: global|tenant|owner",
    input_generator: "same key and request twice; same key with the declared different_payload; a unique value created twice by the same principal; the same tenant/owner-unique value by an allowed principal of another tenant/owner",
    oracle: "same key: the repeat answers the first status and declared state is unchanged (else FAIL DUPLICATE_EFFECT / IDEMPOTENT_ANSWER_DIFFERS); different payload: state equals the state after the first (else FAIL PAYLOAD_APPLIED_UNDER_SAME_KEY); "
      + "duplicate: must be rejected with unchanged state; cross-scope: a protected value of the first record FAIL (CROSS_SCOPE_EXPOSURE), the first record gone or a declared value of it changed FAIL (CROSS_SCOPE_OVERWRITE, any status); PASS only with a declared all_scopes probe showing the first record intact, exactly one separate record in the other scope and declared protected values not returned; a 4xx, a first_scope probe or any other evidence INCONCLUSIVE",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-REUSE", family: "REUSE", test_class: "STATE_SEQUENCE", applicability: "declared artifacts[] (a value one request issues and others consume: reset token, one-time code, download link)",
    input_generator: "the captured artifact used a second time (single_use), after each declared revocation, by every OTHER principal allowed on the use request (account takeover), in another declared artifact's use slot, and after a declared short TTL (env + wait)",
    oracle: `${REJECT_ORACLE}; gated by the artifact baseline (issue + first use succeed); an issue, first use or revocation that did not succeed makes the case INCONCLUSIVE`,
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-HIJACK", family: "HIJACK", test_class: "PERMISSION", applicability: "credentials declaring bound_to headers; declared session_fixation",
    input_generator: "the principal's own credential with another principal's declared binding header values; the session cookie set before the declared login reused (alone) after it; each followed by a control without the credential/session",
    oracle: "must be rejected; an acceptance is FAIL (CREDENTIAL_BINDING_IGNORED / SESSION_FIXATION_ACCEPTED) only when the control is rejected with 4xx, else INCONCLUSIVE (CREDENTIAL_NOT_SHOWN_RESPONSIBLE)",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-CSRF", family: "HIJACK", test_class: "PERMISSION", applicability: "declared write requests whose principal's credential is a cookie (token variants need the csrf declaration)",
    input_generator: `Origin/Referer ${CSRF_FOREIGN_ORIGIN} with the declared token removed; the issued token removed, empty or a fixed foreign value; another principal's valid token with this session; each followed by a control without the session cookie`,
    oracle: "must be rejected with unchanged state; an acceptance is FAIL (CSRF_ACCEPTED / CSRF_TOKEN_NOT_ENFORCED / CSRF_TOKEN_NOT_BOUND) only when the control is rejected with 4xx, else INCONCLUSIVE",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-CSRF-REPLAY", family: "REUSE", test_class: "STATE_SEQUENCE", applicability: "the csrf declaration with rotated_by or single_use, on cookie-authenticated write requests",
    input_generator: "the token issued before a declared logout/rotation replayed after it; a single-use token used twice; each followed by a control without the session cookie",
    oracle: "must be rejected; an acceptance is FAIL (CSRF_TOKEN_REPLAY_ACCEPTED) only when the control is rejected with 4xx, else INCONCLUSIVE",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-WEBHOOK-AUTH", family: "WEBHOOK", test_class: "PERMISSION", applicability: "declared webhooks[] (a POST request, a signature scheme and a TEST secret)",
    input_generator: "signed by the driver at send time: the signature's first character flipped; the signature header omitted; signed with CDAS's published foreign secret; a stale and a future timestamp (beyond the declared tolerance; timestamped schemes); "
      + "the payload changed after signing; a signed timestamp or id header changed after signing; the declared wrong issuer",
    oracle: "must be rejected with 4xx and declared state unchanged; an acceptance is FAIL with the check's code (e.g. WEBHOOK_SIGNATURE_NOT_VERIFIED); 5xx FAIL",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-WEBHOOK-REPLAY", family: "WEBHOOK", test_class: "IDEMPOTENCY", applicability: "declared webhooks[]; the re-signed replay needs a signed timestamp and an event identity (event_id or the scheme's id header)",
    input_generator: "the valid delivery sent twice with identical bytes and headers; the same event re-signed with a fresh timestamp after it was processed",
    oracle: "the first delivery must succeed (else INCONCLUSIVE); the repeat: any non-5xx status with declared state unchanged (else FAIL WEBHOOK_DUPLICATE_PROCESSED / WEBHOOK_REPLAY_PROCESSED); no state probe: INCONCLUSIVE",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-WEBHOOK-EVENT", family: "WEBHOOK", test_class: "NEGATIVE", applicability: "declared unsupported_event_types (with event_type) and required_members",
    input_generator: "validly signed deliveries carrying each declared unsupported event type; validly signed deliveries with each declared required member removed",
    oracle: "unsupported type: any non-5xx status with declared state unchanged (else FAIL WEBHOOK_UNSUPPORTED_EVENT_PROCESSED); member removed: 4xx with state unchanged (2xx FAIL WEBHOOK_SCHEMA_NOT_ENFORCED, 5xx FAIL)",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-WEBHOOK-CHAIN", family: "WEBHOOK", test_class: "PERMISSION", applicability: "declared webhooks[]",
    input_generator: "an invalidly signed delivery whose body is also schema-invalid (truncated JSON), then the reference: the declared body invalidly signed",
    oracle: "both rejected with the SAME 4xx status (authentication runs before schema validation) and declared state unchanged; a different status FAIL WEBHOOK_SCHEMA_BEFORE_AUTH; an acceptance FAIL WEBHOOK_SIGNATURE_NOT_VERIFIED; a reference not rejected with 4xx INCONCLUSIVE",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-WEBHOOK-ORDER", family: "WEBHOOK", test_class: "STATE_SEQUENCE", applicability: "declared webhook_orders[] (two declared webhooks and the declared outcome when reversed)",
    input_generator: "the second delivery, then the first, both validly signed",
    oracle: "reject: the early second delivery 4xx with state unchanged (acceptance FAIL WEBHOOK_OUT_OF_ORDER_ACCEPTED); no_effect: the late first delivery leaves declared state unchanged (FAIL WEBHOOK_OUT_OF_ORDER_PROCESSED); "
      + "final_state: the declared probe's pointers equal the declared values afterwards (FAIL WEBHOOK_OUT_OF_ORDER_STATE)",
    required_evidence: STATE_EVIDENCE, ...COMMON },
  { id: "ADV-TRANSPORT-HSTS", family: "TRANSPORT", test_class: "SECURITY", applicability: "declared transport.hsts (tls_at app: over HTTPS; tls_at proxy: with X-Forwarded-Proto https and the declared proxy headers)",
    input_generator: "the declared hsts.request",
    oracle: "Strict-Transport-Security present (else FAIL HSTS_MISSING) with max-age >= the declared minimum and includeSubDomains when declared (else FAIL HSTS_WEAK); 5xx FAIL",
    required_evidence: ["status", "transport"], ...COMMON },
  { id: "ADV-TRANSPORT-COOKIE", family: "TRANSPORT", test_class: "SECURITY", applicability: "declared transport.session_cookies (same channel rule as HSTS)",
    input_generator: "the declared set_by request of each session cookie",
    oracle: "the cookie carries the declared Secure / HttpOnly / SameSite attributes (else FAIL COOKIE_INSECURE); the cookie not set: INCONCLUSIVE; values are never read; 5xx FAIL",
    required_evidence: ["status", "transport"], ...COMMON },
  { id: "ADV-TRANSPORT-REDIRECT", family: "TRANSPORT", test_class: "SECURITY", applicability: "declared transport.redirect (tls_at app: needs http_port; tls_at proxy: X-Forwarded-Proto with the declared proxy headers)",
    input_generator: "the declared redirect.request over plain HTTP (app) or with X-Forwarded-Proto http (proxy); with X-Forwarded-Proto https the request must succeed",
    oracle: "a declared redirect status with an https Location (else FAIL HTTP_NOT_REDIRECTED); the forwarded-https request: a declared success status; 5xx FAIL",
    required_evidence: ["status", "transport"], ...COMMON },
  { id: "ADV-TRANSPORT-PROXY", family: "TRANSPORT", test_class: "SECURITY", applicability: "tls_at proxy with declared proxy.headers and transport.redirect",
    input_generator: "the declared redirect.request with X-Forwarded-Proto https but WITHOUT the declared proxy headers (an untrusted client claiming HTTPS)",
    oracle: "still redirected to https (else FAIL FORWARDED_PROTO_TRUSTED); 5xx FAIL",
    required_evidence: ["status", "transport"], ...COMMON },
  { id: "ADV-TRANSPORT-OUTBOUND", family: "TRANSPORT", test_class: "SECURITY", applicability: "declared transport.outbound (a request that calls a TLS dependency)",
    input_generator: "the CDAS TLS stub presents a wrong-host, an expired, an untrusted-CA and a self-signed certificate (one case each), then the valid certificate as the control",
    oracle: "the stub must receive no HTTP request over the bad certificate (else FAIL TLS_CERT_NOT_VALIDATED; any status, 5xx included, is acceptable); the control must reach the stub (else INCONCLUSIVE)",
    required_evidence: ["status", "stub_hits", "control_status"], ...COMMON },
  { id: "ADV-BUFFER-BINARY", family: "BUFFER", test_class: "BOUNDARY", applicability: "declared binary_formats (the authoritative layout of a request's body)",
    input_generator: "the declared layout re-encoded with consistent length values 0/1/max-1/max/max+1 (payload resized), length fields that disagree with the bytes present (+1, -1, huge, width maximum, negative), integer width extremes, truncated header/payload, an empty body and combined length mismatches; each between a sentinel-planting prime step and the unmodified control",
    oracle: "crash FAIL; readiness lost on independent evidence (confirmed exit, or a 5xx re-check where startup answered non-5xx) FAIL, a re-check unanswered while the process runs INCONCLUSIVE; 5xx FAIL; consistent max-1/max SUCCEED; 0/1 MAY_ACCEPT; above max per over_limit (reject: else FAIL BUFFER_LIMIT_NOT_ENFORCED); malformed MUST_REJECT (else FAIL BUFFER_MALFORMED_ACCEPTED); the sentinel in the judged response but not in the control FAIL OOB_DISCLOSURE (absence is not proof)",
    required_evidence: ["status", "live_after", "oob"], ...COMMON },
  { id: "ADV-BUFFER-JSON", family: "BUFFER", test_class: "BOUNDARY", applicability: "declared json_lengths (a body member declaring the count of a body array)",
    input_generator: "count and array resized together to 0/1/max-1/max/max+1, and counts that disagree with the array (+1, -1, huge, negative); each between a prime step with an added sentinel member and the unmodified control",
    oracle: "crash FAIL; readiness lost on independent evidence (confirmed exit, or a 5xx re-check where startup answered non-5xx) FAIL, a re-check unanswered while the process runs INCONCLUSIVE; 5xx FAIL; max-1/max SUCCEED; 0/1 MAY_ACCEPT; max+1 MUST_REJECT (else FAIL BUFFER_LIMIT_NOT_ENFORCED); mismatches MUST_REJECT (else FAIL BUFFER_MALFORMED_ACCEPTED); OOB_DISCLOSURE as for binary",
    required_evidence: ["status", "live_after", "oob"], ...COMMON },
  { id: "ADV-CRASH-PROTO", family: "CRASH", test_class: "RESOURCE_LIMIT", applicability: "opt-in (families includes CRASH): declared requests whose declared body is a JSON object",
    input_generator: "reference: the declared body with a per-case sentinel nested under an ordinary member (cdas_pp_ref), then follow-ups (the unmodified declared request and each declared state probe); judged: the same sentinel under __proto__ / constructor.prototype, then the same follow-ups; one target lifetime per case",
    oracle: "crash (exit not by CDAS) FAIL SERVER_CRASH; readiness lost after the judged step on independent evidence (the process exited on its own before the re-check, or the re-check answered 5xx where the instance answered non-5xx at startup) FAIL READINESS_LOST, a re-check unanswered while the process runs INCONCLUSIVE READINESS_UNANSWERED; 5xx FAIL SERVER_ERROR; acceptance or rejection otherwise allowed; the sentinel in a follow-up after the judged step but not after the reference FAIL PROTOTYPE_POLLUTION_LEAKED (in both, or a follow-up holding a stored copy of the payload: INCONCLUSIVE, not attributable); a follow-up crash or 5xx after the judged step but not after the reference FAIL PROTOTYPE_POLLUTION_EFFECT; follow-ups unanswered, or a readiness poll during the request unanswered: no PASS (INCONCLUSIVE); absence is not proof; the crash classifier is attached as evidence and never changes the verdict",
    required_evidence: ["status", "live_after", "crash_case", "crash"], ...COMMON,
    timeout: "per-request timeout from target.request_timeout_ms; a judged step whose target exited is re-sent at most CRASH_REPEAT_LIMIT (2) times, each after a restart; whole run bounded by the sandbox wall-clock timeout" },
  { id: "ADV-CRASH-NUMERIC", family: "CRASH", test_class: "RESOURCE_LIMIT", applicability: "opt-in (families includes CRASH): declared integer/number body fields present in the declared request",
    input_generator: "raw JSON numerals 1e400, -1e400, 1e-400 (number fields only) and a 30-digit integer in the field (valid JSON, not a finite double / safe integer)",
    oracle: "outside a declared min/max MUST_REJECT (else FAIL NUMBER_OUT_OF_RANGE_ACCEPTED), else MAY_ACCEPT; crash FAIL SERVER_CRASH; readiness lost on independent evidence FAIL READINESS_LOST, a re-check unanswered while the process runs INCONCLUSIVE READINESS_UNANSWERED; 5xx FAIL SERVER_ERROR; a readiness poll during the request unanswered: no PASS (INCONCLUSIVE); the crash classifier is evidence only",
    required_evidence: ["status", "live_after", "crash_case", "crash"], ...COMMON,
    timeout: "per-request timeout from target.request_timeout_ms; a judged step whose target exited is re-sent at most CRASH_REPEAT_LIMIT (2) times, each after a restart; whole run bounded by the sandbox wall-clock timeout" },
  { id: "ADV-CRASH-RESTART-REPLAY", family: "CRASH", test_class: "STATE_SEQUENCE", applicability: "opt-in (families includes CRASH): the 9a TOKEN reuse, 9b REUSE/CSRF replay, SEQUENCE stale/idempotent replay, WORKFLOW step replay, COLLISION idempotency and 9c WEBHOOK duplicate/replay cases of the same declaration (CRASH-013/014/017)",
    input_generator: "the source case's steps with a CDAS kill step (SIGKILL, restart keeping /tmp) inserted right before its judged step; the judged replay gets a readiness re-check and the explicit delayed-exit window",
    oracle: "the source case's own oracle (family, expectation, control, probes around the judged step, now after the restart); plus the recovery checks: crash point not reached, restart not reported or not ready while running, steps before the crash not succeeding, window or re-check missing: no PASS; restart exiting on its own FAIL RESTART_FAILED; exit in the window after the restart or the replay FAIL; the crash classifier is evidence only",
    required_evidence: ["status", "state_before_sha256", "state_after_sha256", "recovery", "crash"], ...COMMON,
    timeout: "per-request timeout; each kill step adds a restart (target.startup_timeout_ms) and the explicit exit window (crash.exit_watch_ms, default 1000 ms), both charged to the run's time budget" },
  { id: "ADV-CRASH-DURABLE", family: "CRASH", test_class: "STATE_SEQUENCE", applicability: "opt-in: crash.durable_probes (CRASH-012)",
    input_generator: "declared probes, the declared setup requests, the probes again, a CDAS kill + restart keeping /tmp, the probes after the restart",
    oracle: "probes after the restart differ from before the kill FAIL RECOVERY_STATE_CHANGED; equal PASS; a probe unreadable or the setup leaving the probes unchanged INCONCLUSIVE; plus the recovery checks",
    required_evidence: ["recovery"], ...COMMON },
  { id: "ADV-CRASH-AUTHZ", family: "CRASH", test_class: "PERMISSION", applicability: "opt-in: crash.authz_changes (CRASH-015)",
    input_generator: "check (must succeed), the declared change, check (control: must be 4xx), CDAS kill + restart keeping /tmp, check (judged)",
    oracle: "check accepted after the restart while the control was rejected FAIL AUTHZ_STATE_LOST_AFTER_RESTART; still 4xx PASS; control not 4xx or the first check not succeeding INCONCLUSIVE; 5xx FAIL; plus the recovery checks",
    required_evidence: ["status", "recovery"], ...COMMON },
  { id: "ADV-CRASH-ATOMIC", family: "CRASH", test_class: "STATE_SEQUENCE", applicability: "opt-in: crash.atomic_requests (a declared write request with a declared dependency; CRASH-018)",
    input_generator: "setup, probes, the request with the target SIGKILLed when it calls the declared dependency stub, restart keeping /tmp, probes; a separate fresh-target reference run (setup, probes, the request once, probes)",
    oracle: "probes after the restart equal the untouched state or the reference's completed state PASS; anything else FAIL PARTIAL_TRANSACTION_AFTER_RESTART; reference failing, not comparable or showing no effect, probes unreadable INCONCLUSIVE; crash point not reached: no PASS",
    required_evidence: ["recovery"], ...COMMON },
  { id: "ADV-CRASH-RETRY", family: "CRASH", test_class: "IDEMPOTENCY", applicability: "opt-in: crash.atomic_requests whose request declares an idempotency_key (CRASH-016)",
    input_generator: "as ADV-CRASH-ATOMIC, plus a retry of the same request (same idempotency key) after the restart (judged)",
    oracle: "probes after the retry show neither the untouched state nor one completed run FAIL DUPLICATE_SIDE_EFFECT_AFTER_CRASH_RETRY; one completed run PASS; untouched INCONCLUSIVE; 5xx or a crash on the retry FAIL; plus the recovery checks",
    required_evidence: ["status", "recovery"], ...COMMON },
  { id: "ADV-CORRUPT-STATE", family: "CRASH", test_class: "STATE_SEQUENCE", applicability: "opt-in: declared corruption.persisted_state files (or /tmp fallback files)",
    input_generator: "setup requests, state probes, CDAS kill + file corruption (empty, truncated, invalid bytes, deleted), restart keeping /tmp, state probes",
    oracle: "corrupted state accepted or unhandled crash on restart FAIL RECOVERY_STATE_CORRUPTED; graceful recovery / clean rejection PASS; target not reached / unreadable probe INCONCLUSIVE; plus recovery checks",
    required_evidence: ["status", "recovery"], ...COMMON },
  { id: "ADV-CORRUPT-UPLOAD", family: "CRASH", test_class: "NEGATIVE", applicability: "opt-in: declared corruption.uploads",
    input_generator: "declared upload request sent with malformed multipart boundary, truncated body, invalid binary bytes, and missing parts",
    oracle: "malformed upload must be rejected (4xx) without process crash or 5xx; 5xx FAIL SERVER_ERROR; crash FAIL SERVER_CRASH; 2xx/3xx FAIL MALFORMED_UPLOAD_ACCEPTED",
    required_evidence: ["status", "live_after"], ...COMMON },
  { id: "ADV-CORRUPT-STARTUP", family: "CRASH", test_class: "ERROR", applicability: "opt-in: declared corruption.startup_files",
    input_generator: "target started with startup config/input file corrupted (empty, truncated, invalid bytes, deleted)",
    oracle: "critical startup file corrupted: target exits cleanly or fails readiness without unhandled crash PASS; unhandled SIGSEGV/crash FAIL; non-critical file: gracefully degrades or starts PASS",
    required_evidence: ["status", "recovery"], ...COMMON },
];


/** Identity of the fixed exploratory corpus (recorded with the seed in every preview and result). */
export const EXPLORATORY_CORPUS_SHA256 = sha256Hex(canonicalJson(EXPLORATORY_CORPUS));
export const exploratoryRecord = (): { corpus_sha256: string; seed: number; per_field: number; corpus_size: number } =>
  ({ corpus_sha256: EXPLORATORY_CORPUS_SHA256, seed: EXPLORATORY_SEED, per_field: EXPLORATORY_PER_FIELD, corpus_size: EXPLORATORY_CORPUS.length });

/* ---------- JSON pointer helpers (declared pointers only; no escapes) ---------- */

const segs = (p: string): string[] => p.split("/").slice(1);

export function getAt(obj: unknown, pointer: string): { found: boolean; value: unknown } {
  let cur: unknown = obj;
  for (const s of segs(pointer)) {
    if (cur === null || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, s)) return { found: false, value: undefined };
    cur = (cur as Record<string, unknown>)[s];
  }
  return { found: true, value: cur };
}

/** Returns a deep copy with the pointer set (value) or removed (undefined). Null when the parent does not exist. */
export function withValue(obj: Record<string, unknown>, pointer: string, value: unknown): Record<string, unknown> | null {
  const copy = JSON.parse(JSON.stringify(obj)) as Record<string, unknown>;
  const parts = segs(pointer);
  let cur: Record<string, unknown> = copy;
  for (const s of parts.slice(0, -1)) {
    const next = cur[s];
    if (next === null || typeof next !== "object" || Array.isArray(next)) return null;
    cur = next as Record<string, unknown>;
  }
  const last = parts[parts.length - 1]!;
  if (value === undefined) delete cur[last]; else cur[last] = value;
  return copy;
}

export const show = (v: unknown): string => {
  if (v === undefined) return "(absent)";
  if (typeof v === "string") return v.length > 40 ? JSON.stringify(`${v.slice(0, 20)}…`) + ` (length ${v.length})` : JSON.stringify(v);
  const j = JSON.stringify(v);
  return j.length > 80 ? `${j.slice(0, 77)}…` : j;
};
/** Header and cookie values are never reproduced in a result; only their length is. */
export const showIn = (where: Field["in"], v: unknown): string =>
  (where === "header" || where === "cookie") && v !== undefined && v !== null ? `(${where} value, length ${String(v).length})` : show(v);

/* ---------- wire construction ---------- */

function queryString(q: Record<string, string | number | boolean | null>): string {
  const keys = Object.keys(q).sort();
  if (keys.length === 0) return "";
  return "?" + keys.map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(String(q[k]))}`).join("&");
}

export interface WireOverride {
  principal?: string;
  body?: Record<string, unknown> | null;
  query?: Record<string, string | number | boolean | null>;
  /** Path placeholder values; null renders an empty segment. */
  path_params?: Record<string, string | number | null>;
  /** Header overrides by case-insensitive name, applied after principal + request headers; null removes the header. */
  headers?: Record<string, string | null>;
  /** Cookie overrides inside the Cookie header; null removes the cookie. */
  cookies?: Record<string, string | null>;
  method?: string;
  /** undefined: application/json when a body is sent; null: no Content-Type header; a string: that value. */
  content_type?: string | null;
  /** Replaces the JSON-serialized body. */
  raw?: { text: string } | { b64: string } | { expand: BodyExpand };
  liveness?: boolean;
  /** Stage 9c: the signing of a declared webhook's request (undefined: the valid default; null: unsigned). */
  sign?: WebhookSign | null;
}

function setHeader(h: Record<string, string>, name: string, v: string | null): void {
  for (const k of Object.keys(h)) if (k.toLowerCase() === name.toLowerCase()) delete h[k];
  if (v !== null) h[name] = v;
}

export function wireFor(cfg: AdversaryConfig, r: DeclaredRequest, o: WireOverride = {}): WireRequest {
  const principal = o.principal ?? r.principal;
  const pr = cfg.principals[principal]!;
  const body = o.body === undefined ? r.body : o.body;
  const headers: Record<string, string> = { ...pr.headers, ...r.headers };
  for (const [k, v] of Object.entries(o.headers ?? {})) setHeader(headers, k, v);
  if (o.cookies !== undefined) {
    const jarKey = Object.keys(headers).find((k) => k.toLowerCase() === "cookie");
    const jar = parseCookies(jarKey === undefined ? undefined : headers[jarKey]);
    for (const [k, v] of Object.entries(o.cookies)) {
      const i = jar.findIndex(([n]) => n === k);
      if (v === null) { if (i >= 0) jar.splice(i, 1); } else if (i >= 0) jar[i] = [k, v]; else jar.push([k, v]);
    }
    setHeader(headers, jarKey ?? "cookie", jar.length > 0 ? jar.map(([k, v]) => `${k}=${v}`).join("; ") : null);
  }
  // Stage 9c BUFFER: a request with a declared binary layout sends the encoded layout unless the case replaces the body.
  const fmt = cfg.binary_formats.find((b) => b.request === r.id);
  if (fmt !== undefined && o.raw === undefined && o.body === undefined) o = { ...o, raw: { b64: encodeFields(fmt.fields).toString("base64") }, content_type: o.content_type ?? fmt.content_type };
  const sendsBody = body !== null || o.raw !== undefined;
  if (o.content_type !== undefined) setHeader(headers, "content-type", o.content_type);
  else if (sendsBody) setHeader(headers, "content-type", "application/json");
  const params: Record<string, string | number | null> = { ...r.path_params, ...o.path_params };
  const path = r.path.replace(/\{([^/{}]*)\}/g, (_m, n: string) => {
    const v = params[n];
    return v === null || v === undefined ? "" : encodeURIComponent(String(v));
  });
  const w: WireRequest = {
    request_id: r.id, principal, method: o.method ?? r.method, target: `${path}${queryString(o.query ?? r.query)}`,
    headers: Object.fromEntries(Object.entries(headers).sort(([a], [b]) => (a < b ? -1 : 1))),
    body: body === null ? null : JSON.stringify(body),
  };
  if (o.raw !== undefined) {
    if ("text" in o.raw) w.body = o.raw.text;
    else if ("b64" in o.raw) { w.body = null; w.body_b64 = o.raw.b64; }
    else { w.body = null; w.body_expand = o.raw.expand; }
  }
  if (o.liveness === true) w.liveness = true;
  // Stage 9c: every wire of a declared webhook's request is signed at send time, so every family runs behind a valid signature.
  const wi = cfg.webhooks.findIndex((x) => x.request === r.id);
  if (wi >= 0 && o.sign !== null) w.sign = o.sign ?? { key: wi, ts: "now", mutate: "none", id: webhookEventId(wi) };
  return w;
}

/** Bytes the driver will send as the body of a wire request (null: no body). */
export function wireBodyBytes(w: WireRequest): number | null {
  if (w.body_b64 !== undefined) return Buffer.from(w.body_b64, "base64").length;
  if (w.body_expand !== undefined) {
    const e = w.body_expand;
    return Buffer.byteLength(e.template) - Buffer.byteLength(e.marker) + Buffer.byteLength(e.prefix) + Buffer.byteLength(e.unit) * e.count + Buffer.byteLength(e.suffix);
  }
  return w.body === null ? null : Buffer.byteLength(w.body);
}

/* ---------- field access (all five places a declared field can live) ---------- */

export function fieldValue(cfg: AdversaryConfig, r: DeclaredRequest, f: Field): { found: boolean; value: unknown } {
  const name = segs(f.pointer)[0]!;
  const none = { found: false, value: undefined };
  switch (f.in) {
    case "body": return r.body === null ? none : getAt(r.body, f.pointer);
    case "query": return getAt(r.query, f.pointer);
    case "path": return Object.prototype.hasOwnProperty.call(r.path_params, name) ? { found: true, value: r.path_params[name] } : none;
    case "header": { const v = composedHeader(cfg, r.headers, r.principal, name); return v === undefined ? none : { found: true, value: v }; }
    case "cookie": {
      const c = parseCookies(composedHeader(cfg, r.headers, r.principal, "cookie")).find(([k]) => k === name);
      return c === undefined ? none : { found: true, value: c[1] };
    }
  }
}

export const textOf = (v: unknown): string => (typeof v === "string" ? v : JSON.stringify(v));

/** The override that puts `value` (undefined: remove) into the field. Null when a body parent does not exist. */
export function overrideFor(r: DeclaredRequest, f: Field, value: unknown): WireOverride | null {
  const name = segs(f.pointer)[0]!;
  switch (f.in) {
    case "query": {
      const q: Record<string, string | number | boolean | null> = { ...r.query };
      if (value === undefined) delete q[name]; else q[name] = value as string | number | boolean | null;
      return { query: q };
    }
    case "path": return { path_params: { [name]: value === undefined || value === null ? null : textOf(value) } };
    case "header": return { headers: { [name]: value === undefined ? null : textOf(value) } };
    case "cookie": return { cookies: { [name]: value === undefined ? null : textOf(value) } };
    case "body": {
      const b = withValue(r.body ?? {}, f.pointer, value);
      return b === null ? null : { body: b };
    }
  }
}

/** Header and cookie values must be printable ASCII on the wire (and a cookie value cannot carry ';' or ','). */
export const wireSafe = (where: Field["in"], v: unknown): boolean => {
  if (where !== "header" && where !== "cookie") return true;
  const t = textOf(v);
  return /^[\x20-\x7e]*$/.test(t) && (where === "header" || !/[;,]/.test(t));
};

/* ---------- generation helpers ---------- */

export const allowedOf = (r: DeclaredRequest): string[] => r.allowed_principals ?? [r.principal];

function wrongTypes(t: Field["type"]): { variant: string; value: unknown }[] {
  switch (t) {
    case "string": return [{ variant: "number", value: 12345 }, { variant: "object", value: { x: 1 } }];
    case "integer": return [{ variant: "string", value: "12345" }, { variant: "fraction", value: 1.5 }, { variant: "boolean", value: true }];
    case "number": return [{ variant: "string", value: "12345" }, { variant: "boolean", value: true }];
    case "boolean": return [{ variant: "string", value: "true" }, { variant: "number", value: 1 }];
    case "object": return [{ variant: "array", value: [1] }, { variant: "string", value: "x" }];
    case "array": return [{ variant: "object", value: { x: 1 } }, { variant: "string", value: "x" }];
  }
}

/** Text-only places (path, header, cookie): every value is text, so a type mutation is text that does not parse as the declared type. */
function wrongTextTypes(t: Field["type"]): { variant: string; value: string }[] {
  switch (t) {
    case "integer": return [{ variant: "non_numeric", value: "abc" }, { variant: "fraction", value: "1.5" }];
    case "number": return [{ variant: "non_numeric", value: "abc" }];
    case "boolean": return [{ variant: "non_boolean", value: "maybe" }];
    default: return [];
  }
}

const EXTREMES: readonly { id: string; value: number }[] = [
  { id: "2p53", value: 9007199254740992 }, { id: "neg_2p53", value: -9007199254740992 },
  { id: "1e308", value: 1e308 }, { id: "neg_1e308", value: -1e308 }, { id: "min_subnormal", value: 5e-324 },
];
const LONG_BODY_STRING = 1024 * 1024;
const LONG_TEXT = 8 * 1024;
const LARGE_COLLECTION = 100000;
const OVERSIZED_BODY = 8 * 1024 * 1024;
const NEST_DEPTH = 10000;
const MARK = "@@CDAS_EXPAND@@";
const LITERAL = "@@CDAS_LITERAL@@";
const UNDECLARED_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const;

/** Inserts a member as the first member of a JSON object text. */
const insertFirst = (objText: string, member: string): string => (objText === "{}" ? `{${member}}` : `{${member},${objText.slice(1)}`);

/** Deterministic corpus selection for one field: EXPLORATORY_PER_FIELD distinct entries, spread from a seed-derived start. */
function exploratoryPicks(key: string, len: number): number[] {
  if (len === 0) return [];
  const n = Math.min(EXPLORATORY_PER_FIELD, len);
  const start = parseInt(sha256Hex(`${EXPLORATORY_SEED}:${key}`).slice(0, 8), 16) % len;
  const step = Math.max(1, Math.floor(len / n));
  return Array.from({ length: n }, (_v, j) => (start + j * step) % len);
}

/** Envelopes the MAGNITUDE family may use: the repository's validated declarations only. */
export interface MagnitudeInputs { path: string; status: string; errors: readonly string[]; byId: ReadonlyMap<string, EnvelopeView> }

export type PushInput = Omit<PlannedCase, "case_id" | "fresh_target" | "judged" | "depends_on_baseline"> & Partial<Pick<PlannedCase, "fresh_target" | "judged" | "depends_on_baseline">> & { key: string };

export function generateCases(
  cfg: AdversaryConfig,
  only?: { request_ids?: readonly string[] | undefined; case_ids?: readonly string[] | undefined; families?: readonly (MutationFamily | "BASELINE")[] | undefined; corruption?: boolean | undefined },
  magnitude?: MagnitudeInputs | null,
): GeneratedCases {
  const cases: PlannedCase[] = [];
  const skipped: SkippedMutation[] = [];
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));

  const push = (c: PushInput): void => {
    const { key, ...rest } = c;
    cases.push({ fresh_target: true, judged: 0, depends_on_baseline: [rest.request_id], ...rest, case_id: `${rest.family}:${rest.request_id}:${key}` });
  };
  const firstOnPath = new Map<string, string>();
  for (const r of cfg.requests) if (!firstOnPath.has(r.path)) firstOnPath.set(r.path, r.id);

  for (const r of cfg.requests) {
    if (only?.request_ids && !only.request_ids.includes(r.id)) continue;
    const baseWire = wireFor(cfg, r);
    push({ key: "baseline", test_class: "HAPPY", family: "BASELINE", strategy_id: "ADV-BASELINE", request_id: r.id, principal: r.principal,
      description: "the declared request, unmodified, must produce a declared success status", expectation: "SUCCEED", mutation: null, steps: [baseWire], effect: r.effect, depends_on_baseline: [] });

    for (const f of r.fields) {
      const textual = f.in === "path" || f.in === "header" || f.in === "cookie";
      const present = fieldValue(cfg, r, f);
      const original = present.value;
      const note = (variant: string, to: unknown): MutationNote => ({ pointer: f.pointer, in: f.in, variant, from: showIn(f.in, original), to: showIn(f.in, to) });
      const add = (family: MutationFamily, strategy_id: string, test_class: TestClass, variant: string, to: unknown, expectation: Expectation, why: string,
        extra: { raw?: WireOverride["raw"]; extra_protected?: string[] } = {}): void => {
        if (!wireSafe(f.in, to)) { skipped.push({ request_id: r.id, pointer: f.pointer, family, reason: `variant ${variant}: the value cannot be sent in a ${f.in} (printable ASCII only)` }); return; }
        const o = overrideFor(r, f, to);
        if (o === null) { skipped.push({ request_id: r.id, pointer: f.pointer, family, reason: `parent of ${f.pointer} is not an object in the declared request` }); return; }
        if (extra.raw !== undefined) o.raw = extra.raw;
        push({ key: `${f.in}${f.pointer}:${variant}`, test_class, family, strategy_id, request_id: r.id, principal: r.principal,
          description: `${f.pointer}: ${why}`, expectation, mutation: note(variant, to), steps: [wireFor(cfg, r, o)], effect: r.effect,
          ...(extra.extra_protected !== undefined && extra.extra_protected.length > 0 ? { extra_protected: extra.extra_protected } : {}) });
      };
      /** A body field whose value the driver expands to a large size (keeps the plan small). */
      const addExpanded = (variant: string, prefix: string, unit: string, count: number, suffix: string, why: string): void => {
        const o = overrideFor(r, f, MARK);
        if (o === null || o.body === undefined || o.body === null) { skipped.push({ request_id: r.id, pointer: f.pointer, family: "BOUNDS", reason: `parent of ${f.pointer} is not an object in the declared request` }); return; }
        const expand: BodyExpand = { template: JSON.stringify(o.body), marker: JSON.stringify(MARK), prefix, unit, count, suffix };
        push({ key: `${f.in}${f.pointer}:${variant}`, test_class: "BOUNDARY", family: "BOUNDS", strategy_id: "ADV-BOUNDS", request_id: r.id, principal: r.principal,
          description: `${f.pointer}: ${why}`, expectation: "MAY_ACCEPT", mutation: { pointer: f.pointer, in: f.in, variant, from: showIn(f.in, original), to: `(${variant}, ${count} units)` },
          steps: [wireFor(cfg, r, { ...o, raw: { expand } })], effect: r.effect });
      };
      if (!present.found) {
        skipped.push({ request_id: r.id, pointer: f.pointer, family: "TYPE", reason: `field ${f.pointer} is not present in the declared request; its mutations need a declared value to derive from` });
        continue;
      }

      // TYPE
      if (textual) for (const w of wrongTextTypes(f.type)) add("TYPE", "ADV-TYPE", "TYPE_MUTATION", w.variant, w.value, "MUST_REJECT", `text ${JSON.stringify(w.value)} where ${f.type} is declared`);
      else for (const w of wrongTypes(f.type)) add("TYPE", "ADV-TYPE", "TYPE_MUTATION", w.variant, w.value, "MUST_REJECT", `value of JSON type ${w.variant} where ${f.type} is declared`);

      // NULLABILITY
      if (f.required && f.in !== "path") add("NULLABILITY", "ADV-NULLABILITY", "NULL_MISSING", "missing", undefined, "MUST_REJECT", "required field omitted");
      if (f.in === "body") add("NULLABILITY", "ADV-NULLABILITY", "NULL_MISSING", "null", null, f.nullable ? "MAY_ACCEPT" : "MUST_REJECT", f.nullable ? "nullable field set to null" : "non-nullable field set to null");
      {
        const minLen = f.min_length ?? 0;
        let empty: { value: unknown; expectation: Expectation; why: string } | null = null;
        const enumExcludes = f.enum !== undefined && !f.enum.includes("");
        if (f.type === "string" && f.min_length !== 1) empty = minLen >= 1 || enumExcludes
          ? { value: "", expectation: "MUST_REJECT", why: minLen >= 1 ? `empty string where min_length ${minLen} is declared` : "empty string, which is not in the declared enumeration" }
          : { value: "", expectation: "MAY_ACCEPT", why: "empty string (no minimum length declared)" };
        else if (f.type !== "string" && (textual || f.in === "query")) empty = { value: "", expectation: "MUST_REJECT", why: `empty text where ${f.type} is declared` };
        else if (f.in === "body" && f.type === "array") empty = { value: [], expectation: "MAY_ACCEPT", why: "empty array (no minimum declared)" };
        else if (f.in === "body" && f.type === "object") empty = { value: {}, expectation: "MAY_ACCEPT", why: "empty object (no minimum declared)" };
        if (empty !== null && JSON.stringify(empty.value) !== JSON.stringify(original)) add("NULLABILITY", "ADV-NULLABILITY", "NULL_MISSING", "empty", empty.value, empty.expectation, empty.why);
      }

      // BOUNDS
      const num = f.type === "integer" || f.type === "number";
      const safe = (n: number): boolean => Number.isSafeInteger(n) || (f.type === "number" && Number.isFinite(n) && Math.abs(n) < 1e15);
      const onWire = (n: number): unknown => (textual ? String(n) : n);
      if (num) {
        if (f.min !== undefined) {
          if (safe(f.min - 1)) add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "below_min", onWire(f.min - 1), "MUST_REJECT", `below declared minimum ${f.min}`);
          add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "at_min", onWire(f.min), "MAY_ACCEPT", `exactly the declared minimum ${f.min}`);
        }
        if (f.max !== undefined) {
          if (safe(f.max + 1)) add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "above_max", onWire(f.max + 1), "MUST_REJECT", `above declared maximum ${f.max}`);
          add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "at_max", onWire(f.max), "MAY_ACCEPT", `exactly the declared maximum ${f.max}`);
        }
        for (const x of EXTREMES) {
          if (f.type === "integer" && !Number.isInteger(x.value)) continue;
          if (x.value === f.min || x.value === f.max || x.value === original) continue;
          const out = (f.min !== undefined && x.value < f.min) || (f.max !== undefined && x.value > f.max);
          add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", `extreme_${x.id}`, onWire(x.value), out ? "MUST_REJECT" : "MAY_ACCEPT",
            out ? `extreme value ${x.value} outside the declared range` : `extreme value ${x.value} (no declared bound excludes it)`);
        }
      }
      if (f.type === "string") {
        if (f.min_length !== undefined && f.min_length > 0) {
          add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "below_min_length", "x".repeat(f.min_length - 1), "MUST_REJECT", `length ${f.min_length - 1} is below declared min_length ${f.min_length}`);
          add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "at_min_length", "x".repeat(f.min_length), "MAY_ACCEPT", `exactly the declared min_length ${f.min_length}`);
        }
        if (f.max_length !== undefined) {
          if (f.max_length > 20000) skipped.push({ request_id: r.id, pointer: f.pointer, family: "BOUNDS", reason: `max_length ${f.max_length} exceeds the 20000-character generation limit` });
          else {
            add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "above_max_length", "x".repeat(f.max_length + 1), "MUST_REJECT", `length ${f.max_length + 1} is above declared max_length ${f.max_length}`);
            add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "at_max_length", "x".repeat(f.max_length), "MAY_ACCEPT", `exactly the declared max_length ${f.max_length}`);
          }
        } else if (f.in === "body") addExpanded("long_string", "\"", "x", LONG_BODY_STRING, "\"", `a ${LONG_BODY_STRING}-character string (no max_length declared)`);
        else add("BOUNDS", "ADV-BOUNDS", "BOUNDARY", "long_string", "x".repeat(LONG_TEXT), "MAY_ACCEPT", `a ${LONG_TEXT}-character value (no max_length declared)`);
      }
      if (f.type === "array" && f.in === "body") addExpanded("large_collection", "[", "0,", LARGE_COLLECTION - 1, "0]", `an array of ${LARGE_COLLECTION} items (no maximum declared)`);

      // ENUM
      if (f.enum !== undefined) {
        const strings = f.enum.filter((v): v is string => typeof v === "string");
        const out = f.enum.every((v) => typeof v === "number") ? Math.max(...(f.enum as number[])) + 1 : "__cdas_not_in_enum__";
        add("ENUM", "ADV-ENUM", "NEGATIVE", "not_in_set", textual ? String(out) : out, "MUST_REJECT", "value outside the declared enumeration");
        const flip = strings.map((s) => (s === s.toUpperCase() ? s.toLowerCase() : s.toUpperCase())).find((s) => !f.enum!.includes(s));
        if (flip !== undefined) add("ENUM", "ADV-ENUM", "NEGATIVE", "case_flip", flip, "MUST_REJECT", "case-changed enumeration member");
      }

      // IDENTITY object swap (declared alternatives only; CDAS never invents an id)
      f.identity_alternatives.forEach((alt, i) => {
        add("IDENTITY", "ADV-IDENTITY", "PERMISSION", `alt:${alt.kind}:${i}`, textual ? textOf(alt.value) : alt.value, "MUST_REJECT",
          `declared ${alt.kind.replace("_", " ")} object id swapped in for the principal's own`, { extra_protected: alt.protected_values });
      });

      // EXPLORATORY: fixed corpus, seed-selected entries, declared string fields only
      if (f.type === "string") {
        const usable = EXPLORATORY_CORPUS.filter((e) => wireSafe(f.in, e.value));
        for (const k of exploratoryPicks(`${r.id}:${f.in}${f.pointer}`, usable.length)) {
          const e = usable[k]!;
          add("EXPLORATORY", "ADV-EXPLORATORY", "EXPLORATORY", `corpus:${e.id}`, e.value, "MAY_ACCEPT", `exploratory corpus entry '${e.id}'`);
        }
      }
    }

    // MAGNITUDE (section 34.9): decimal fields judged against their DECLARED envelope only.
    for (const f of r.fields) {
      if (!f.decimal) continue;
      const skip = (reason: string): void => { skipped.push({ request_id: r.id, pointer: f.pointer, family: "MAGNITUDE", reason }); };
      if (f.envelope === undefined) { skip("decimal field declares no envelope: CDAS never invents a range, so no magnitude case is generated (a value envelope specification is needed)"); continue; }
      const env = magnitude?.byId.get(f.envelope);
      if (env === undefined) {
        skip(`envelope '${f.envelope}' is not an effective declaration (${magnitude ? `${magnitude.path} is ${magnitude.status}${magnitude.errors.length ? `: ${magnitude.errors[0]}` : ""}` : "no envelope file was loaded"})`);
        continue;
      }
      const orig = fieldValue(cfg, r, f);
      const od = orig.found ? decimalText(orig.value) : null;
      if (od === null) { skip(`declared value of ${f.pointer} is not an exact decimal in the declared request; magnitude variants derive from it`); continue; }
      const variants = magnitudeVariants(od, env);
      const seenValues = new Set<string>([od, ...variants.map((v) => v.value)]);
      for (const g of r.fields) {
        if (g === f || (g.in !== "body" && g.in !== "query")) continue;
        const gv = fieldValue(cfg, r, g);
        const text = gv.found ? scalarText(gv.value) : null;
        if (text === null || seenValues.has(text)) continue;
        seenValues.add(text);
        const roleSwap = g.decimal && g.role !== undefined && f.role !== undefined && g.role !== f.role;
        variants.push(roleSwap
          ? { variant: `role_swap:${g.role}_into_${f.role}`, value: text, why: `the '${g.role}' value of ${g.pointer} placed in the '${f.role}' field` }
          : { variant: `swap_from:${g.in}${g.pointer}`, value: text, why: `the value of ${g.pointer} placed in the amount field (field swap)` });
      }
      const untested: string[] = [];
      for (const v of variants) {
        const atBound = v.variant === "at_hard_max" || v.variant === "at_hard_min";
        const out = outsideHard(v.value, env);
        if (!out && !atBound) { untested.push(v.variant); continue; }
        const wire = wireValue(f, v.value);
        if (wire.kind === "unrepresentable") { skipped.push({ request_id: r.id, pointer: f.pointer, family: "MAGNITUDE", reason: `variant ${v.variant}: ${wire.reason}` }); continue; }
        const o = overrideFor(r, f, wire.value);
        if (o === null) { skip(`variant ${v.variant}: parent of ${f.pointer} is not an object in the declared request`); continue; }
        const bound = atBound || v.variant === "above_hard_max" || v.variant === "below_hard_min";
        push({
          key: `${f.in}${f.pointer}:${v.variant}`, test_class: bound ? "BOUNDARY" : "NEGATIVE", family: "MAGNITUDE", strategy_id: "ADV-MAGNITUDE", request_id: r.id, principal: r.principal,
          description: `${f.pointer}: ${v.why}${out ? ` (outside the declared hard envelope [${env.hard.min}, ${env.hard.max}] of ${env.declaration_id})` : ""}`,
          expectation: out ? "MUST_REJECT" : "MAY_ACCEPT",
          mutation: { pointer: f.pointer, in: f.in, variant: v.variant, from: show(orig.value), to: show(wire.value) }, steps: [wireFor(cfg, r, o)], effect: r.effect,
        });
      }
      if (untested.length > 0)
        skip(`${untested.length} variant(s) stay inside the declared hard envelope [${env.hard.min}, ${env.hard.max}] of ${env.declaration_id} and are not tested (plausibility inside the hard bounds needs a declared context and baselines): ${untested.join(", ")}`);
    }

    // IDENTITY: every declared principal that is not expected to succeed
    const allowed = new Set(allowedOf(r));
    for (const name of Object.keys(cfg.principals).sort()) {
      if (allowed.has(name)) continue;
      push({
        key: `as:${name}`, test_class: "PERMISSION", family: "IDENTITY", strategy_id: "ADV-IDENTITY", request_id: r.id, principal: name,
        description: `request executed as '${name}' (${cfg.principals[name]!.kind}), which is not an allowed principal`, expectation: "MUST_REJECT",
        mutation: { pointer: null, in: "principal", variant: `as:${name}`, from: r.principal, to: name }, steps: [wireFor(cfg, r, { principal: name })], effect: r.effect,
        depends_on_baseline: [r.id], escalation: escalationAxes(cfg, r, name),
      });
    }
    if (Object.keys(cfg.principals).every((name) => allowed.has(name)))
      skipped.push({ request_id: r.id, pointer: null, family: "IDENTITY", reason: "NOT_APPLICABLE: every declared principal is an allowed principal of this request, so no principal substitution has to be rejected" });
    // Stage 9a: every OTHER allowed principal performs the request too (the observed authorization matrix needs its allowed edges).
    for (const name of [...allowed].sort()) {
      if (name === r.principal || cfg.principals[name] === undefined) continue;
      push({
        key: `as_allowed:${name}`, test_class: "HAPPY", family: "IDENTITY", strategy_id: "ADV-IDENTITY-ALLOWED", request_id: r.id, principal: name,
        description: `request executed as allowed principal '${name}' (${cfg.principals[name]!.kind}) must produce a declared success status`, expectation: "SUCCEED",
        mutation: { pointer: null, in: "principal", variant: `as_allowed:${name}`, from: r.principal, to: name }, steps: [wireFor(cfg, r, { principal: name })], effect: r.effect,
        depends_on_baseline: [],
      });
    }

    generateRequestLevel(cfg, r, firstOnPath.get(r.path) === r.id, push, skipped, only);
    generateAuthority(cfg, r, push, skipped);
    generateMassAssignment(cfg, r, push, skipped);
  }

  // SEQUENCE
  for (const s of cfg.sequences) {
    const reqs = s.steps.map((id) => byId.get(id)!);
    if (only?.request_ids && !s.steps.some((id) => only.request_ids!.includes(id))) continue;
    // Stage 9b: with declared captures the in-order and replay cases carry the captured values; a case that leaves out or reverses
    // the source step keeps the declared values (the captured value does not exist yet).
    const declared = reqs.map((r) => wireFor(cfg, r));
    const wires = s.captures.length > 0 ? capturedSequenceWires(cfg, s) : declared;
    const first = reqs[0]!;
    const last = reqs[reqs.length - 1]!;
    const base = {
      test_class: "STATE_SEQUENCE" as const, family: "SEQUENCE" as const, strategy_id: "ADV-SEQUENCE", request_id: s.id, principal: first.principal,
      fresh_target: true, depends_on_baseline: [] as string[], effect: last.effect,
    };
    const seq = (to: string[]): MutationNote["to"] => to.join(",");
    push({ ...base, key: "in_order", description: `sequence '${s.id}' in declared order against a fresh target must complete`, expectation: "SUCCEED",
      mutation: { pointer: null, in: "sequence", variant: "in_order", from: s.steps.join(","), to: s.steps.join(",") }, steps: wires, judged: wires.length - 1 });
    if (s.requires_prior)
      push({ ...base, key: "without_first", description: `step '${s.steps[1]}' executed without its prerequisite '${s.steps[0]}' must be rejected`, expectation: "MUST_REJECT",
        mutation: { pointer: null, in: "sequence", variant: "without_first", from: s.steps.join(","), to: seq(s.steps.slice(1)) },
        steps: declared.slice(1), judged: 0, effect: reqs[1]!.effect, principal: reqs[1]!.principal });
    if (s.requires_prior && s.steps.length > 2)
      push({ ...base, key: "reverse", description: `the sequence in reverse order: step '${s.steps[s.steps.length - 1]}' first, without any prerequisite, must be rejected`, expectation: "MUST_REJECT",
        mutation: { pointer: null, in: "sequence", variant: "reverse", from: s.steps.join(","), to: seq([...s.steps].reverse()) },
        steps: [...declared].reverse(), judged: 0, effect: last.effect, principal: last.principal });
    else if (s.requires_prior)
      skipped.push({ request_id: s.id, pointer: null, family: "SEQUENCE", reason: "reverse order is not generated for a two-step sequence: it judges the same step without its prerequisite as without_first" });
    if (s.idempotent_replay)
      push({ ...base, key: "replay_last", description: `repeating step '${s.steps[s.steps.length - 1]}' must not change declared state`, expectation: "REPLAY_NO_EFFECT",
        mutation: { pointer: null, in: "sequence", variant: "replay_last", from: s.steps.join(","), to: seq([...s.steps, s.steps[s.steps.length - 1]!]) },
        steps: [...wires, repeatWire(wires[wires.length - 1]!)], judged: wires.length });
    if (s.stale_replay)
      push({ ...base, key: "stale_replay", description: `replaying the first step '${s.steps[0]}' after the sequence completed must not change declared state (stale or one-time input reuse)`,
        expectation: "REPLAY_NO_EFFECT", mutation: { pointer: null, in: "sequence", variant: "stale_replay", from: s.steps.join(","), to: seq([...s.steps, s.steps[0]!]) },
        steps: [...wires, repeatWire(wires[0]!)], judged: wires.length, effect: first.effect, principal: first.principal });
  }

  // APPROVAL (section 34.9 multi-approver)
  generateApprovalFlows(cfg, only, magnitude, push, skipped);

  // Stage 16c: ENTITLEMENT (paid-feature-from-free-account)
  generateEntitlements(cfg, only, push);

  // Stage 9b: WORKFLOW, RACE, COLLISION, REUSE, HIJACK (incl. CSRF variants)
  generateWorkflow(cfg, only, push, skipped);

  // Stage 9c: WEBHOOK (signature, timestamp, replay, event type, schema, chain order, out-of-order)
  generateWebhooks(cfg, only, push, skipped);

  // Stage 9c: TRANSPORT (HSTS, session-cookie flags, HTTP->HTTPS redirect, untrusted X-Forwarded-Proto, outbound certificate validation)
  generateTransport(cfg, only, push, skipped);

  // Stage 9c: BUFFER (declared binary layouts and JSON length members: lengths, truncation, mismatches, OOB sentinel)
  generateBuffer(cfg, only, push, skipped);

  // Stage 9d: CRASH (opt-in: prototype-pollution sentinel with follow-ups, out-of-range numerals; crash-loop re-send, readiness during/after)
  generateCrash(cfg, only, push, skipped);

  // Stage 9d step 5: CRASH restart replay (opt-in): CRASH-013/014/017 derived from the cases above, CRASH-012/015/016/018 from `crash`.
  const recoveryCoverage = generateRecovery(cfg, only, [...cases], push, skipped);

  // Execution order: baselines first, then by declaration order of the request/sequence (so prerequisites declared
  // earlier run earlier), then by case id. The order is part of the evidence (casesHash).
  const decl = new Map<string, number>(cfg.requests.map((r, i) => [r.id, i]));
  cfg.sequences.forEach((s, i) => decl.set(s.id, cfg.requests.length + i));
  cfg.approval_flows.forEach((f, i) => decl.set(f.id, cfg.requests.length + cfg.sequences.length + i));
  [...cfg.races.map((x) => x.id), ...cfg.artifacts.map((x) => x.id), ...cfg.session_fixation.map((x) => x.id), ...cfg.webhook_orders.map((x) => x.id)].forEach((id) => decl.set(id, decl.size));
  cfg.requests.forEach((r, i) => { decl.set(`${r.id}#csrf`, i); for (const p of Object.keys(cfg.principals)) decl.set(`${r.id}#csrf@${p}`, i); });
  cases.sort((a, b) => {
    const ra = a.family === "BASELINE" ? 0 : 1, rb = b.family === "BASELINE" ? 0 : 1;
    if (ra !== rb) return ra - rb;
    const da = decl.get(a.request_id) ?? 0, db = decl.get(b.request_id) ?? 0;
    if (da !== db) return da - db;
    return a.case_id < b.case_id ? -1 : a.case_id > b.case_id ? 1 : 0;
  });
  const seen = new Set<string>();
  const unique = cases.filter((c) => (seen.has(c.case_id) ? false : (seen.add(c.case_id), true)));
  const famFiltered = only?.families ? unique.filter((c) => c.family === "BASELINE" || only.families!.includes(c.family)) : unique;
  // Stage 9b: a baseline of something that is not a declared request (an artifact, a CSRF-token flow) is kept only while a case it gates is.
  const needed = new Set(famFiltered.flatMap((c) => c.depends_on_baseline));
  const byFamily = famFiltered.filter((c) => c.family !== "BASELINE" || byId.has(c.request_id) || needed.has(c.request_id));
  const filtered = only?.case_ids ? byFamily.filter((c) => only.case_ids!.includes(c.case_id)) : byFamily;
  const cov = recoveryCoverage === null ? null : finalizeCoverage(recoveryCoverage, new Set(filtered.map((c) => c.case_id)));
  const max = cfg.limits.max_cases;
  if (filtered.length > max) return { cases: filtered.slice(0, max), skipped, truncated: { generated: filtered.length, kept: max }, recovery_coverage: cov ? finalizeCoverage(cov, new Set(filtered.slice(0, max).map((c) => c.case_id))) : null };
  return { cases: filtered, skipped, truncated: null, recovery_coverage: cov };
}

/** Stage 8D request-level families: METHOD, CONTENT_TYPE, CREDENTIAL, SERIALIZATION, RESOURCE, DEPENDENCY, EXPLORATORY keys. */
function generateRequestLevel(cfg: AdversaryConfig, r: DeclaredRequest, firstOnPath: boolean, push: (c: PushInput) => void, skipped: SkippedMutation[], only?: { corruption?: boolean | undefined }): void {
  const common = { request_id: r.id, principal: r.principal, effect: r.effect };
  const wire = (variant: string, family: MutationFamily, strategy_id: string, test_class: TestClass, expectation: Expectation, description: string, o: WireOverride, to: string, more: Partial<PushInput> = {}): void => {
    push({ key: variant, family, strategy_id, test_class, expectation, description, ...common,
      mutation: { pointer: null, in: family === "DEPENDENCY" ? "dependency" : "wire", variant, from: "(as declared)", to }, steps: [wireFor(cfg, r, o)], ...more });
  };

  // METHOD: undeclared methods on a declared path (judged as a write against the declared state probes).
  if (firstOnPath) {
    const declared = new Set(cfg.requests.filter((x) => x.path === r.path).map((x) => x.method));
    for (const m of UNDECLARED_METHODS) {
      if (declared.has(m)) continue;
      const body = m === "GET" || m === "DELETE" ? null : (r.body ?? {});
      wire(`method:${m}`, "METHOD", "ADV-METHOD", "NEGATIVE", "MUST_REJECT", `${m} ${r.path} is not a declared method of this path`, { method: m, body }, m, { effect: "write" });
    }
  }

  // CREDENTIAL: tamper with the declared credential of the request's principal.
  const cred = cfg.principals[r.principal]!.credential;
  if (cred !== undefined) {
    const anonAllowed = allowedOf(r).some((p) => cfg.principals[p]?.kind === "unauthenticated");
    const value = cred.in === "header" ? composedHeader(cfg, r.headers, r.principal, cred.name)
      : parseCookies(composedHeader(cfg, r.headers, r.principal, "cookie")).find(([k]) => k === cred.name)?.[1];
    if (anonAllowed) skipped.push({ request_id: r.id, pointer: null, family: "CREDENTIAL", reason: "NOT_PERFORMED: an unauthenticated principal is allowed on this request, so neither a tampered nor a removed credential has to be rejected and no case can show credential enforcement" });
    else if (value !== undefined) {
      // Controls (user decision 2026-10-12): an accepted tampered credential is attributed to the credential only when the same request
      // without the declared credential is rejected. `removed` IS that request, so its control strips every credential-like input the
      // principal sends (all of the principal's declared headers and the whole Cookie header); request-level headers are kept.
      const control = wireFor(cfg, r, cred.in === "header" ? { headers: { [cred.name]: null } } : { cookies: { [cred.name]: null } });
      const stripAll = wireFor(cfg, r, { headers: { ...Object.fromEntries(Object.keys(cfg.principals[r.principal]!.headers).map((k) => [k, null])), ...(cred.in === "header" ? { [cred.name]: null } : {}), cookie: null } });
      const variants: { v: string; val: string | null; why: string }[] = [
        { v: "removed", val: null, why: "credential removed" },
        { v: "empty", val: "", why: "credential empty" },
      ];
      if (value.length >= 2) variants.push({ v: "truncated", val: value.slice(0, Math.floor(value.length / 2)), why: "credential truncated to half its length" });
      if (value.length >= 1) variants.push({ v: "flipped", val: value.slice(0, -1) + (value.endsWith("A") ? "B" : "A"), why: "credential with its last character changed" });
      const scheme = /^(\S+)\s+\S/.exec(value);
      if (scheme !== null) variants.push({ v: "scheme_only", val: scheme[1]!, why: "only the authentication scheme word, no token" });
      for (const x of variants) {
        if (x.val !== null && x.val === value) continue;
        const o: WireOverride = cred.in === "header" ? { headers: { [cred.name]: x.val } } : { cookies: { [cred.name]: x.val } };
        push({ key: `credential:${x.v}`, family: "CREDENTIAL", strategy_id: "ADV-CREDENTIAL", test_class: "PERMISSION", expectation: "MUST_REJECT",
          description: `${x.why} (${cred.in} '${cred.name}' of principal '${r.principal}')`, ...common,
          mutation: { pointer: null, in: cred.in, variant: x.v, from: `(${cred.in} value, length ${value.length})`, to: x.val === null ? "(absent)" : `(${cred.in} value, length ${x.val.length})` },
          steps: [wireFor(cfg, r, o), x.val === null ? stripAll : control], control_step: 1 });
      }
    }
  } else if (cfg.principals[r.principal]!.kind === "unauthenticated") {
    skipped.push({ request_id: r.id, pointer: null, family: "CREDENTIAL", reason: `NOT_APPLICABLE: the request's principal '${r.principal}' is unauthenticated and declares no credential, so there is no credential to tamper with` });
  } else {
    skipped.push({ request_id: r.id, pointer: null, family: "CREDENTIAL", reason: `NOT_PERFORMED: principal '${r.principal}' (${cfg.principals[r.principal]!.kind}) declares no credential, so credential enforcement cannot be tested` });
  }

  // DEPENDENCY: the declared dependency hangs (TIMEOUT), answers 503, resets, or corrupts responses (ERROR).
  if (r.dependency !== undefined) {
    const d = r.dependency;
    const depDef = cfg.dependencies.find((x) => x.id === d.id);
    const modes: { mode: DependencyMode; tc: TestClass; sid: string; why: string }[] = [
      { mode: "hang", tc: "TIMEOUT", sid: "ADV-DEPENDENCY-TIMEOUT", why: "accepts the connection and never answers" },
      { mode: "status_503", tc: "ERROR", sid: "ADV-DEPENDENCY-FAILURE", why: "answers 503" },
      { mode: "reset", tc: "ERROR", sid: "ADV-DEPENDENCY-FAILURE", why: "resets the connection" },
    ];
    // Stage 9d step 6: Dependency corruption modes (D6) generated when dependency declares corruption
    if (depDef?.corruption === true && only?.corruption !== false) {
      modes.push(
        { mode: "invalid_json", tc: "ERROR", sid: "ADV-DEPENDENCY-CORRUPTION", why: "answers with malformed non-JSON body bytes" },
        { mode: "truncated", tc: "ERROR", sid: "ADV-DEPENDENCY-CORRUPTION", why: "answers with a payload truncated to half length" },
        { mode: "protocol_drop", tc: "ERROR", sid: "ADV-DEPENDENCY-CORRUPTION", why: "abruptly drops the connection mid-stream" },
        { mode: "corrupt_headers", tc: "ERROR", sid: "ADV-DEPENDENCY-CORRUPTION", why: "answers with malformed HTTP header lines" },
      );
    }
    for (const m of modes)
      wire(`dep:${d.id}:${m.mode}`, "DEPENDENCY", m.sid, m.tc, "DEGRADE", `dependency '${d.id}' ${m.why}; the target must answer with a declared degraded status [${d.degraded_status.join(", ")}]`, {}, m.mode,
        { dependency_mode: { id: d.id, mode: m.mode }, degraded_status: [...d.degraded_status] });
  }


  if (r.body === null) {
    for (const family of ["CONTENT_TYPE", "SERIALIZATION", "RESOURCE"] as const)
      skipped.push({ request_id: r.id, pointer: null, family, reason: "NOT_APPLICABLE: the request declares no body (body null), so there is no body to mutate" });
    return;
  }
  const base = JSON.stringify(r.body);
  const strict = r.strict_content_type;
  const strictly = (why: string): { e: Expectation; why: string } => strict ? { e: "MUST_REJECT", why: `${why} (strict_content_type declared)` } : { e: "MAY_ACCEPT", why: `${why} (no strict_content_type declared: acceptance allowed)` };

  // CONTENT_TYPE
  for (const [v, ct, label] of [["text_plain", "text/plain", "Content-Type text/plain"], ["form_urlencoded", "application/x-www-form-urlencoded", "Content-Type application/x-www-form-urlencoded"], ["missing", null, "no Content-Type header"]] as const) {
    const x = strictly(`JSON body sent with ${label}`);
    wire(`content_type:${v}`, "CONTENT_TYPE", "ADV-CONTENT-TYPE", "NEGATIVE", x.e, x.why, { content_type: ct }, ct ?? "(absent)");
  }
  wire("content_type:charset_latin1", "CONTENT_TYPE", "ADV-CONTENT-TYPE", "NEGATIVE", "MAY_ACCEPT", "application/json with charset=iso-8859-1 on an ASCII body (acceptance allowed)",
    { content_type: "application/json; charset=iso-8859-1" }, "application/json; charset=iso-8859-1");

  // SERIALIZATION
  const numField = r.fields.find((f) => f.in === "body" && (f.type === "integer" || f.type === "number") && getAt(r.body, f.pointer).found);
  const strField = r.fields.find((f) => f.in === "body" && f.type === "string" && getAt(r.body, f.pointer).found);
  const literalAt = (lit: string): string => {
    const b = numField !== undefined ? withValue(r.body!, numField.pointer, LITERAL) : null;
    return b !== null ? JSON.stringify(b).replace(JSON.stringify(LITERAL), lit) : insertFirst(base, `"__cdas_number":${lit}`);
  };
  wire("serialization:truncated", "SERIALIZATION", "ADV-SERIALIZATION", "NEGATIVE", "MUST_REJECT", "JSON body truncated to half its length",
    { raw: { text: base.slice(0, Math.max(1, Math.floor(base.length / 2))) } }, "(truncated JSON)");
  wire("serialization:nan", "SERIALIZATION", "ADV-SERIALIZATION", "NEGATIVE", "MUST_REJECT", `NaN literal (not JSON) ${numField ? `in ${numField.pointer}` : "as an added member"}`,
    { raw: { text: literalAt("NaN") } }, "NaN");
  wire("serialization:infinity", "SERIALIZATION", "ADV-SERIALIZATION", "NEGATIVE", "MUST_REJECT", `Infinity literal (not JSON) ${numField ? `in ${numField.pointer}` : "as an added member"}`,
    { raw: { text: literalAt("Infinity") } }, "Infinity");
  {
    const b = strField !== undefined ? withValue(r.body, strField.pointer, LITERAL) : null;
    const text = b !== null ? JSON.stringify(b) : insertFirst(base, `"__cdas_text":${JSON.stringify(LITERAL)}`);
    const at = text.indexOf(LITERAL);
    const bytes = Buffer.concat([Buffer.from(text.slice(0, at)), Buffer.from([0xc3, 0x28, 0xff, 0xfe]), Buffer.from(text.slice(at + LITERAL.length))]);
    const x = strictly(`invalid UTF-8 bytes ${strField ? `in ${strField.pointer}` : "in an added member"}`);
    wire("serialization:invalid_utf8", "SERIALIZATION", "ADV-SERIALIZATION", "NEGATIVE", x.e, x.why, { raw: { b64: bytes.toString("base64") } }, "(invalid UTF-8)");
  }
  {
    const x = strictly("UTF-8 byte-order mark before the JSON text");
    wire("serialization:bom", "SERIALIZATION", "ADV-SERIALIZATION", "NEGATIVE", x.e, x.why, { raw: { b64: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(base)]).toString("base64") } }, "(BOM + JSON)");
  }
  const firstKey = Object.keys(r.body)[0];
  if (firstKey !== undefined)
    wire("serialization:duplicate_key", "SERIALIZATION", "ADV-SERIALIZATION", "NEGATIVE", "MAY_ACCEPT", `member '${firstKey}' duplicated with a different value (acceptance allowed; never 5xx)`,
      { raw: { text: insertFirst(base, `${JSON.stringify(firstKey)}:"__cdas_duplicate__"`) } }, "(duplicate key)");
  else skipped.push({ request_id: r.id, pointer: null, family: "SERIALIZATION", reason: "duplicate_key needs at least one declared body member" });

  // RESOURCE: sizes and nesting, each followed by a liveness re-check.
  const padded = withValue(r.body, "/__cdas_pad", MARK)!;
  const padTemplate = JSON.stringify(padded);
  const padFixed = Buffer.byteLength(padTemplate) - Buffer.byteLength(JSON.stringify(MARK)) + 2;
  const padTo = (total: number): BodyExpand | null => (total - padFixed < 0 ? null : { template: padTemplate, marker: JSON.stringify(MARK), prefix: "\"", unit: "x", count: total - padFixed, suffix: "\"" });
  if (r.max_body_bytes !== undefined) {
    const e = padTo(r.max_body_bytes + 1);
    if (e === null) skipped.push({ request_id: r.id, pointer: null, family: "RESOURCE", reason: `the declared body is already larger than max_body_bytes ${r.max_body_bytes} + 1` });
    else wire("resource:over_declared_max", "RESOURCE", "ADV-RESOURCE", "RESOURCE_LIMIT", "MUST_REJECT", `a ${r.max_body_bytes + 1}-byte body, one byte above the declared max_body_bytes ${r.max_body_bytes}`,
      { raw: { expand: e }, liveness: true }, `(${r.max_body_bytes + 1} bytes)`);
  } else {
    const e = padTo(OVERSIZED_BODY);
    if (e === null) skipped.push({ request_id: r.id, pointer: null, family: "RESOURCE", reason: `the declared body is already larger than the ${OVERSIZED_BODY}-byte oversized-body size; no oversized_8m case is generated` });
    else wire("resource:oversized_8m", "RESOURCE", "ADV-RESOURCE", "RESOURCE_LIMIT", "MAY_ACCEPT", `an ${OVERSIZED_BODY}-byte body (no max_body_bytes declared: acceptance allowed, exhaustion is not)`,
      { raw: { expand: e }, liveness: true }, `(${OVERSIZED_BODY} bytes)`);
  }
  const nest = withValue(r.body, "/__cdas_nest", MARK)!;
  wire("resource:deep_nesting", "RESOURCE", "ADV-RESOURCE", "RESOURCE_LIMIT", "MAY_ACCEPT", `an array nested ${NEST_DEPTH} levels deep in an added member (acceptance allowed, exhaustion is not)`,
    { raw: { expand: { template: JSON.stringify(nest), marker: JSON.stringify(MARK), prefix: "", unit: "[", count: NEST_DEPTH, suffix: "]".repeat(NEST_DEPTH) } }, liveness: true }, `(depth ${NEST_DEPTH})`);

  // EXPLORATORY prototype keys
  wire("exploratory:proto_key", "EXPLORATORY", "ADV-EXPLORATORY", "EXPLORATORY", "MAY_ACCEPT", "a __proto__ member in the body (prototype pollution probe; acceptance allowed)",
    { raw: { text: insertFirst(base, "\"__proto__\":{\"cdas_polluted\":true}") } }, "__proto__");
  wire("exploratory:constructor_key", "EXPLORATORY", "ADV-EXPLORATORY", "EXPLORATORY", "MAY_ACCEPT", "a constructor.prototype member in the body (prototype pollution probe; acceptance allowed)",
    { raw: { text: insertFirst(base, "\"constructor\":{\"prototype\":{\"cdas_polluted\":true}}") } }, "constructor");
}

/* ---------- Stage 8c MAGNITUDE helpers ---------- */

export function scalarText(v: unknown): string | null {
  if (typeof v === "string") return v;
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return null;
}

/** An exact decimal string for a declared value (string, or number whose text is a plain decimal); else null. */
export function decimalText(v: unknown): string | null {
  const t = scalarText(v);
  return t !== null && isDecimal(t) ? t : null;
}

type Wire = { kind: "ok"; value: string | number } | { kind: "unrepresentable"; reason: string };

/**
 * The value to put on the wire for a decimal string. Strings carry it exactly. A numeric field gets a JSON number only
 * when that number is EXACTLY the decimal; anything else is reported as not representable (never rounded).
 */
export function wireValue(f: Field, s: string): Wire {
  if (f.type === "string") return { kind: "ok", value: s };
  if (!isDecimal(s)) return { kind: "unrepresentable", reason: `${JSON.stringify(s)} is not a number and ${f.pointer} is declared ${f.type} (the TYPE family covers wrong JSON types)` };
  if (f.type === "integer" && !/^-?\d+$/.test(s)) return { kind: "unrepresentable", reason: `${s} is not an integer and ${f.pointer} is declared integer` };
  const n = Number(s);
  const back = String(n);
  if (!Number.isFinite(n) || !isDecimal(back) || compareDecimal(back, s) !== 0 || (f.type === "integer" && !Number.isSafeInteger(n)))
    return { kind: "unrepresentable", reason: `${s} is not exactly representable as a JSON number; declare ${f.pointer} as a string-typed decimal to test it` };
  return { kind: "ok", value: n };
}

/** Identity of the generated set (evidence that two runs executed the same cases). */
export const casesHash = (cases: readonly PlannedCase[]): string => hashJson(cases.map((c) => ({
  id: c.case_id, steps: c.steps, e: c.expectation, j: c.judged,
  ...(c.dependency_mode !== undefined ? { d: c.dependency_mode } : {}),
  ...(c.probe_span !== undefined ? { ps: c.probe_span } : {}),
  ...(c.probe_ids !== undefined ? { pi: c.probe_ids } : {}),
  ...(c.view_check !== undefined ? { v: c.view_check } : {}),
  ...(c.control_step !== undefined ? { cs: c.control_step } : {}),
  ...(c.prior_required === true ? { pr: true } : {}),
  ...(c.accept_rule !== undefined ? { ar: c.accept_rule } : {}),
  ...(c.fail_code !== undefined ? { fc: c.fail_code } : {}),
  ...(c.race !== undefined ? { r: c.race } : {}),
  ...(c.env !== undefined ? { en: c.env } : {}),
  ...(c.cross_scope !== undefined ? { xs: c.cross_scope } : {}),
  ...(c.state_equals !== undefined ? { se: c.state_equals } : {}),
  ...(c.headers_show !== undefined ? { hs: c.headers_show } : {}),
  ...(c.oob !== undefined ? { ob: c.oob } : {}),
  ...(c.pollution !== undefined ? { pp: c.pollution } : {}),
})));
