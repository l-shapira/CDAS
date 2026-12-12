import type { TlsStubMode } from "./tlsAssets.js";
import type { FileCorruptionVariant } from "./vocab.js";
import { createHash } from "node:crypto";
import { lstatSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex, logSwallowed, readBytesBounded } from "@cdas/core";
import {
  loadRequirements, OUTCOME_DELTA_SCHEMA, OutcomeDeltaSchema, REQUIREMENTS_FILE_PATH,
  type Assertion, type ExpectedOutcome, type RequirementsFile,
} from "@cdas/requirements";
import type { AdversaryConfig, DeclaredRequest } from "./config.js";
import type { DriverStepResult } from "./driver.js";
import { wireFor, type BodyExpand, type WebhookSign } from "./mutate.js";
import { stateHash } from "./oracle.js";
import type { CaseResult } from "./run.js";

/**
 * Stage 8c: fills the Stage 7 `cdas.outcome_delta.v1` `observed` for outcomes that a declared adversary request links to
 * (`outcome_id`). Only the closed assertion vocabulary is evaluated, and only from what the sandbox run actually observed:
 * the trigger's response and the DECLARED state/audit probes. An assertion that the declarations cannot observe stays
 * NOT_PERFORMED with the reason; nothing is inferred from a status code, a name or a model.
 */

export type OutcomeDelta = ReturnType<typeof OutcomeDeltaSchema.parse>;

export interface PlanStep {
  sid: string; method: string; target: string; headers: Record<string, string>; body: string | null;
  /** Stage 8D wire extensions (see WireRequest). */
  body_b64?: string; body_expand?: BodyExpand; liveness?: boolean;
  /** Stage 9a: capture a value from this step's JSON response (see WireRequest). */
  capture?: { name: string; pointer: string };
  /** Stage 9b: further captures (JSON pointer or Set-Cookie cookie), a delay before the step, parallel members (see WireRequest, driver). */
  captures?: { name: string; pointer?: string; cookie?: string }[];
  delay_ms?: number;
  par?: PlanStep[];
  /** Stage 9c: signed by the driver at send time (see WireRequest.sign). */
  sign?: WebhookSign;
  /** Stage 9c TRANSPORT (see WireRequest): plain HTTP to the declared http_port; report the transport attributes; TLS stub certificate per dependency. */
  via_http_port?: boolean; observe_transport?: boolean; tls_stub?: Record<string, TlsStubMode>;
  /** Stage 16b item 2 (see driver.ts headersObs): capture every response header name/value (Set-Cookie excluded) on this step. */
  observe_headers?: boolean;
  /** Stage 9d crash points: `kill` (a step of its own: SIGKILL by CDAS, restart keeping /tmp); `kill_on_dep_hit` (kill when this request makes the target call that dependency). */
  kill?: true; kill_on_dep_hit?: string;
  /** Stage 9d CRASH (see WireRequest): readiness polls while in flight; bounded re-send after a target exit (crash loop). */
  probe_during?: boolean; repeat_on_exit?: number;
  /** Stage 9d step 5 (see WireRequest): the explicit delayed-exit observation window after this step's restart or response. */
  exit_watch_ms?: number;
  /** Stage 9d step 6 (see WireRequest): file corruption applied at this step. */
  corrupt?: {
    files?: string[];
    fallback_tmp?: boolean;
    variant: FileCorruptionVariant;
  };
}

export interface RequirementsBlock {
  path: string;
  status: "ABSENT" | "VALID" | "BLOCKED" | "UNBOUND";
  file_sha256: string | null;
  errors: string[];
}

export interface ObserveItem {
  k: number;
  outcome: ExpectedOutcome;
  request: DeclaredRequest;
  group: string;
  pre: string[];
  trigger: string;
  post: string[];
  replay: string | null;
  post2: string[];
}

export interface ObservePlan {
  requirements: RequirementsBlock;
  items: ObserveItem[];
  /** Outcomes that could not be tied to exactly one executable declared request. */
  unlinked: { outcome_id: string; reason: string }[];
  /** Declared requests whose `outcome_id` names no outcome in the (valid, bound) requirements file. */
  unresolved_links: { request_id: string; outcome_id: string; reason: string }[];
}

export interface ObservedOutcomes {
  requirements: RequirementsBlock;
  deltas: OutcomeDelta[];
  unresolved_links: ObservePlan["unresolved_links"];
}

/** Loads `.cdas/requirements.json` through the Stage 7 loader, only if it is part of the bound subject. */
export function loadObservedRequirements(root: string, bound: ReadonlyMap<string, string>): { block: RequirementsBlock; value: RequirementsFile | null } {
  const path = REQUIREMENTS_FILE_PATH;
  const abs = join(root, ...path.split("/"));
  let isFile = false;
  try { const st = lstatSync(abs); isFile = st.isFile() && !st.isSymbolicLink(); } catch (e) { logSwallowed("observe.load_observed_requirements_failed", e, {}, "INFO");  return { block: { path, status: "ABSENT", file_sha256: null, errors: [] }, value: null }; }
  if (!isFile) return { block: { path, status: "BLOCKED", file_sha256: null, errors: [`${path} is not a regular file (symlinks are never followed)`] }, value: null };
  let bytes: Buffer;
  try { bytes = readBytesBounded(abs, 4 * 1024 * 1024); } catch (e) { logSwallowed("observe.load_observed_requirements_failed_2", e, {}, "INFO");  return { block: { path, status: "BLOCKED", file_sha256: null, errors: [`${path} cannot be read: ${(e as Error).message}`] }, value: null }; }
  const sha = sha256Hex(bytes);
  if (bound.get(path) !== sha)
    return { block: { path, status: "UNBOUND", file_sha256: sha, errors: [`${path} is not part of the bound subject, or changed after binding; it is not used`] }, value: null };
  const text = bytes.toString("utf8");
  const loaded = loadRequirements({ has: (p) => bound.has(p), read: () => text, sha256: (p) => bound.get(p) ?? null });
  if (loaded.status !== "VALID")
    return { block: { path, status: loaded.status === "ABSENT" ? "ABSENT" : "BLOCKED", file_sha256: sha, errors: loaded.errors.slice(0, 20).map((e) => `${e.code} ${e.pointer}: ${e.message}`) }, value: null };
  return { block: { path, status: "VALID", file_sha256: sha, errors: [] }, value: loaded.value };
}

function routeMatches(route: string, path: string): boolean {
  const a = route.split("/"), b = path.split("/");
  if (a.length !== b.length) return false;
  return a.every((seg, i) => (/^\{[^/]+\}$/.test(seg) || /^:[^/]+$/.test(seg) ? b[i]!.length > 0 : seg === b[i]));
}

/** Ties each outcome to exactly one declared request, or says why it cannot be. */
export function planObservation(cfg: AdversaryConfig, req: { block: RequirementsBlock; value: RequirementsFile | null }): ObservePlan {
  const base = { requirements: req.block, items: [] as ObserveItem[], unlinked: [] as ObservePlan["unlinked"], unresolved_links: [] as ObservePlan["unresolved_links"] };
  const linked = cfg.requests.filter((r) => r.outcome_id !== undefined);
  if (req.value === null) {
    for (const r of linked) base.unresolved_links.push({ request_id: r.id, outcome_id: r.outcome_id!, reason: `${req.block.path} is ${req.block.status}; no outcome can be resolved` });
    return base;
  }
  const outcomes = [...req.value.outcomes].sort((a, b) => (a.outcome_id < b.outcome_id ? -1 : a.outcome_id > b.outcome_id ? 1 : 0));
  const known = new Set(outcomes.map((o) => o.outcome_id));
  for (const r of linked) if (!known.has(r.outcome_id!)) base.unresolved_links.push({ request_id: r.id, outcome_id: r.outcome_id!, reason: `outcome '${r.outcome_id}' is not declared in ${req.block.path}` });
  let k = 0;
  for (const o of outcomes) {
    const reqs = linked.filter((r) => r.outcome_id === o.outcome_id);
    if (reqs.length === 0) { base.unlinked.push({ outcome_id: o.outcome_id, reason: `no request in .cdas/adversary.json declares outcome_id '${o.outcome_id}', so there is nothing to execute for it` }); continue; }
    if (reqs.length > 1) { base.unlinked.push({ outcome_id: o.outcome_id, reason: `${reqs.length} declared requests (${reqs.map((r) => r.id).join(", ")}) link to this outcome; CDAS does not choose between them` }); continue; }
    const r = reqs[0]!;
    if (o.trigger.kind !== "http") { base.unlinked.push({ outcome_id: o.outcome_id, reason: `the outcome trigger is '${o.trigger.kind}'; the adversary executes declared HTTP requests only` }); continue; }
    if (o.trigger.method !== r.method || !routeMatches(o.trigger.route, r.path)) {
      base.unlinked.push({ outcome_id: o.outcome_id, reason: `outcome trigger is ${o.trigger.method} ${o.trigger.route} but request '${r.id}' is ${r.method} ${r.path}; CDAS does not assume they are the same operation` });
      continue;
    }
    const wantsReplay = o.expected.some((a) => a.type === "duplicate_has_no_additional_effect");
    const probes = cfg.state_probes.length;
    const ids = (p: string, n: number): string[] => Array.from({ length: n }, (_, j) => `o${k}.${p}${j}`);
    base.items.push({
      k, outcome: o, request: r, group: `fresh:outcome:${o.outcome_id}`, pre: ids("pre", probes), trigger: `o${k}.t`, post: ids("post", probes),
      replay: wantsReplay ? `o${k}.t2` : null, post2: wantsReplay ? ids("postr", probes) : [],
    });
    k++;
  }
  return base;
}

/** Steps of one outcome's own fresh-target group, in execution order. */
export function observationSteps(cfg: AdversaryConfig, item: ObserveItem, probeWire: (j: number) => Omit<PlanStep, "sid">): PlanStep[] {
  const w = wireFor(cfg, item.request);
  const trig = (sid: string): PlanStep => ({ sid, method: w.method, target: w.target, headers: w.headers, body: w.body });
  const steps: PlanStep[] = [];
  item.pre.forEach((sid, j) => steps.push({ sid, ...probeWire(j) }));
  steps.push(trig(item.trigger));
  item.post.forEach((sid, j) => steps.push({ sid, ...probeWire(j) }));
  if (item.replay !== null) {
    steps.push(trig(item.replay));
    item.post2.forEach((sid, j) => steps.push({ sid, ...probeWire(j) }));
  }
  return steps;
}

/* ---------- evaluation ---------- */

type R = { evaluable: true; met: boolean; observed: unknown } | { evaluable: false; reason: string };
const met = (observed: unknown): R => ({ evaluable: true, met: true, observed });
const notMet = (observed: unknown): R => ({ evaluable: true, met: false, observed });
const cannot = (reason: string): R => ({ evaluable: false, reason });

function at(v: unknown, pointer: string): { found: boolean; value: unknown } {
  let cur = v;
  for (const s of pointer.split("/").slice(1)) {
    if (cur === null || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, s)) return { found: false, value: undefined };
    cur = (cur as Record<string, unknown>)[s];
  }
  return { found: true, value: cur };
}

const json = (s: DriverStepResult | undefined): { ok: true; value: unknown } | { ok: false } => {
  if (s === undefined || s.error !== null || s.status === null || s.truncated) return { ok: false };
  try { return { ok: true, value: JSON.parse(s.body) as unknown }; } catch (e) { logSwallowed("observe.json_failed", e, {}, "INFO");  return { ok: false }; }
};

const sameScalar = (a: unknown, b: unknown): boolean => (typeof a === "object" || typeof b === "object" || a === undefined || b === undefined ? false : String(a) === String(b));

/** Observed values that might be protected are never copied into a result: a digest stands in for them. */
function safeObserved(v: unknown, protectedValues: readonly string[]): unknown {
  const text = typeof v === "string" ? v : JSON.stringify(v);
  if (text !== undefined && protectedValues.some((p) => text.includes(p)))
    return { redacted: true, reason: "contains a declared protected value", sha256: createHash("sha256").update(text).digest("hex") };
  if (typeof v === "string" && v.length > 200) return { truncated: true, length: v.length, sha256: createHash("sha256").update(v).digest("hex") };
  return v;
}

export interface ObserveContext {
  cfg: AdversaryConfig;
  bySid: ReadonlyMap<string, DriverStepResult>;
  startedGroup: ReadonlyMap<string, boolean>;
  cases: readonly CaseResult[];
}

function evalAssertion(a: Assertion, item: ObserveItem, c: ObserveContext): R {
  const trig = c.bySid.get(item.trigger);
  const r = item.request;
  if (trig === undefined || trig.error !== null || trig.status === null) return cannot(`the trigger produced no response (${trig?.error ?? "not executed"})`);
  const status = trig.status;
  const probes = c.cfg.state_probes;
  const hashAt = (sids: string[]): string | null => {
    if (sids.length === 0) return null;
    const hs = sids.map((sid, j) => { const s = c.bySid.get(sid); return s === undefined ? "ERR:not-run" : stateHash(s.status, s.body, probes[j]!.ignore_pointers); });
    return hs.some((h) => h.startsWith("ERR:")) ? null : hs.join("|");
  };
  const entityProbe = (entity: string): { j: number } | string => {
    const js = probes.map((p, j) => (p.entities[entity] !== undefined ? j : -1)).filter((j) => j >= 0);
    if (js.length === 0) return `no declared state probe maps entity '${entity}' (state_probes[].entities)`;
    if (js.length > 1) return `${js.length} declared state probes map entity '${entity}'; CDAS does not choose between them`;
    return { j: js[0]! };
  };
  const arrayOf = (sid: string | undefined, pointer: string): unknown[] | null => {
    const j = json(sid === undefined ? undefined : c.bySid.get(sid));
    if (!j.ok) return null;
    const x = at(j.value, pointer);
    return x.found && Array.isArray(x.value) ? x.value : null;
  };

  switch (a.type) {
    case "status_equals":
      return status === a.args.status ? met(status) : notMet(status);

    case "field_equals": {
      const j = json(trig);
      if (!j.ok) return cannot("the response is not complete JSON (truncated, empty or not JSON), so the field cannot be read");
      const x = at(j.value, a.args.pointer);
      if (!x.found) return notMet("(absent)");
      const same = x.value === a.args.value;
      return same ? met(safeObserved(x.value, r.protected_values)) : notMet(safeObserved(x.value, r.protected_values));
    }

    case "rejected_no_side_effect": {
      if (status < 400 || status > 499) return notMet({ status });
      const code = c.cfg.target.error_code_pointer;
      if (code === undefined) return cannot("target.error_code_pointer is not declared, so the error code cannot be compared");
      const j = json(trig);
      const got = j.ok ? at(j.value, code) : { found: false, value: undefined };
      const gotCode = got.found && (typeof got.value === "string" || typeof got.value === "number") ? String(got.value) : null;
      if (gotCode !== a.args.error_code) return notMet({ status, error_code: gotCode });
      const before = hashAt(item.pre), after = hashAt(item.post);
      if (before === null || after === null) return cannot("no usable declared state probe: a status and error code alone do not show the absence of a side effect");
      return before === after ? met({ status, error_code: gotCode, state_unchanged: true }) : notMet({ status, error_code: gotCode, state_unchanged: false });
    }

    case "duplicate_has_no_additional_effect": {
      if (item.replay === null) return cannot("no replay step was planned");
      const first = hashAt(item.post), second = hashAt(item.post2);
      if (first === null || second === null) return cannot("no usable declared state probe: a replay's effect cannot be established from the status alone");
      const rep = c.bySid.get(item.replay);
      if (rep === undefined || rep.error !== null || rep.status === null) return cannot("the replayed trigger produced no response");
      return first === second ? met({ replay_status: rep.status, state_unchanged: true }) : notMet({ replay_status: rep.status, state_unchanged: false });
    }

    case "persisted_count": {
      const p = entityProbe(a.args.entity);
      if (typeof p === "string") return cannot(p);
      const arr = arrayOf(item.post[p.j], probes[p.j]!.entities[a.args.entity]!.items);
      if (arr === null) return cannot(`the declared probe response has no array at ${probes[p.j]!.entities[a.args.entity]!.items}`);
      return arr.length === a.args.count ? met(arr.length) : notMet(arr.length);
    }

    case "response_references_persisted": {
      const p = entityProbe(a.args.entity);
      if (typeof p === "string") return cannot(p);
      const m = probes[p.j]!.entities[a.args.entity]!;
      if (m.id_pointer === undefined) return cannot(`entity '${a.args.entity}' declares no id_pointer, so a persisted record cannot be identified`);
      const j = json(trig);
      if (!j.ok) return cannot("the response is not complete JSON, so the referenced value cannot be read");
      const ref = at(j.value, a.args.response_pointer);
      if (!ref.found || typeof ref.value === "object") return notMet("(absent)");
      const arr = arrayOf(item.post[p.j], m.items);
      if (arr === null) return cannot(`the declared probe response has no array at ${m.items}`);
      const hit = arr.some((el) => sameScalar(at(el, m.id_pointer!).value, ref.value));
      return hit ? met({ referenced_id_persisted: true }) : notMet({ referenced_id_persisted: false });
    }

    case "audit_record_created": {
      const js = probes.map((p, j) => (p.audit !== undefined ? j : -1)).filter((j) => j >= 0);
      if (js.length === 0) return cannot("no declared state probe declares an audit location (state_probes[].audit)");
      if (js.length > 1) return cannot(`${js.length} declared state probes declare an audit location; CDAS does not choose between them`);
      const j = js[0]!;
      const au = probes[j]!.audit!;
      const before = arrayOf(item.pre[j], au.items), after = arrayOf(item.post[j], au.items);
      if (before === null || after === null) return cannot(`the declared probe response has no array at ${au.items}`);
      const count = (xs: unknown[]): number => xs.filter((e) => sameScalar(at(e, au.event_pointer).value, a.args.event)).length;
      const b = count(before), n = count(after);
      return n > b ? met({ event_records_before: b, event_records_after: n }) : notMet({ event_records_before: b, event_records_after: n });
    }

    case "out_of_envelope_rejected_no_side_effect": {
      const withDecl = r.fields.filter((f) => f.envelope === a.args.declaration_id);
      if (withDecl.length === 0) return cannot(`no declared field of request '${r.id}' names envelope '${a.args.declaration_id}'`);
      const f = withDecl.find((x) => x.pointer.split("/").pop() === a.args.field);
      if (f === undefined) return cannot(`the declared field(s) naming '${a.args.declaration_id}' are ${withDecl.map((x) => x.pointer).join(", ")}, none named '${a.args.field}'; CDAS does not infer identity from names`);
      const mine = c.cases.filter((x) => x.family === "MAGNITUDE" && x.request_id === r.id && x.mutation?.pointer === f.pointer && x.expectation === "MUST_REJECT");
      if (mine.length === 0) return cannot("no out-of-envelope MAGNITUDE case was generated and run for this field (see skipped_mutations)");
      const failed = mine.filter((x) => x.verdict === "FAIL");
      if (failed.length > 0) return notMet({ cases: mine.length, failed: failed.map((x) => x.case_id).slice(0, 10) });
      const open = mine.filter((x) => x.verdict !== "PASS");
      if (open.length > 0) return cannot(`${open.length} of ${mine.length} out-of-envelope cases are ${[...new Set(open.map((x) => x.verdict))].join("/")}, not PASS`);
      if (c.cfg.target.error_code_pointer === undefined) return cannot("target.error_code_pointer is not declared, so the error code cannot be compared");
      const codes = [...new Set(mine.map((x) => x.evidence.error_code))].sort((x, y) => String(x).localeCompare(String(y)));
      return codes.length === 1 && codes[0] === a.args.error_code ? met({ cases: mine.length, error_code: codes[0] }) : notMet({ cases: mine.length, error_codes: codes });
    }
  }
}

function describe(a: Assertion): string {
  return `${a.type}(${JSON.stringify(a.args)})`;
}

const EXEC_NOTE = "an assertion is evaluated only from the sandbox run's response and the declared state/audit probes";

function finish(outcome: ExpectedOutcome, rs: R[]): OutcomeDelta {
  const idx = (i: number): string => `#${i} ${describe(outcome.expected[i]!)}`;
  const allEvaluable = rs.every((r) => r.evaluable);
  const failed = rs.some((r) => r.evaluable && !r.met);
  const evidence = rs.map((r, i) => (r.evaluable ? `${idx(i)}: ${r.met ? "met" : "NOT met"}; observed ${JSON.stringify(r.observed)}` : `${idx(i)}: not evaluable: ${r.reason}`));
  const delta = rs.flatMap((r, i) => (r.evaluable && !r.met ? [{ assertion_index: i, expected: outcome.expected[i]!.args, observed: r.observed }] : []));
  const missing = rs.flatMap((r, i) => (r.evaluable ? [] : [`${idx(i)} (${r.reason})`]));
  return OutcomeDeltaSchema.parse({
    schema: OUTCOME_DELTA_SCHEMA, outcome_id: outcome.outcome_id, expected: outcome.expected,
    observed: allEvaluable
      ? { status: "OBSERVED", value: rs.map((r, i) => ({ assertion_index: i, type: outcome.expected[i]!.type, met: (r as { met: boolean }).met, observed: (r as { observed: unknown }).observed })), reason: null }
      : { status: "NOT_PERFORMED", value: null, reason: `${missing.length} assertion(s) not evaluable: ${missing.join("; ")}. ${EXEC_NOTE}.` },
    delta, evidence,
    status: failed ? "FAIL" : allEvaluable ? "PASS" : "NOT_PERFORMED",
  });
}

export function notPerformedDelta(outcome: ExpectedOutcome, reason: string): OutcomeDelta {
  return OutcomeDeltaSchema.parse({
    schema: OUTCOME_DELTA_SCHEMA, outcome_id: outcome.outcome_id, expected: outcome.expected,
    observed: { status: "NOT_PERFORMED", value: null, reason }, delta: [], evidence: [], status: "NOT_PERFORMED",
  });
}

/** `whyNot` is set when nothing was executed (no containment, driver failure): every outcome is then NOT_PERFORMED with that reason. */
export function evaluateObservation(plan: ObservePlan, outcomes: readonly ExpectedOutcome[], ctx: ObserveContext | null, whyNot: string | null): ObservedOutcomes {
  const byId = new Map(outcomes.map((o) => [o.outcome_id, o]));
  const deltas: OutcomeDelta[] = [];
  for (const u of plan.unlinked) deltas.push(notPerformedDelta(byId.get(u.outcome_id)!, u.reason));
  for (const item of plan.items) {
    if (ctx === null || whyNot !== null) { deltas.push(notPerformedDelta(item.outcome, whyNot ?? "the sandbox run did not execute")); continue; }
    if (ctx.startedGroup.get(item.group) !== true) { deltas.push(notPerformedDelta(item.outcome, "TARGET_NOT_READY: the declared target did not become ready for this outcome's fresh-target run")); continue; }
    deltas.push(finish(item.outcome, item.outcome.expected.map((a) => evalAssertion(a, item, ctx))));
  }
  deltas.sort((a, b) => (a.outcome_id < b.outcome_id ? -1 : a.outcome_id > b.outcome_id ? 1 : 0));
  return { requirements: plan.requirements, deltas, unresolved_links: plan.unresolved_links };
}
