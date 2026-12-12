import { describe, expect, it } from "vitest";
import {
  attachCrashEvidence, casesHash, classifyCrash, compileAdversaryConfig, CRASH_EXIT_WATCH_MS, finalizeCoverage, generateCases, judge, judgeRecovery, KILL_METHOD, KILL_REQUEST_ID,
  probeReading, RECOVERY_COVERAGE_SCHEMA, withRecovery, type OracleOutcome, type PlannedCase, type ProbeReading, type RecoveryObservation, type RecoveryPlan, type StepObservation,
} from "../src/index.js";
import { RECOVERY_CONFIG } from "./recoveryFixture.js";

/** Stage 9d step 5: restart-replay generation (CRASH-012..018), the `crash` block checks and the recovery oracle. No Docker. */

const compile = (c: unknown) => compileAdversaryConfig(c, ".cdas/adversary.json", null);
const cfg = (() => { const l = compile(RECOVERY_CONFIG); if (l.config === null) throw new Error(l.problems.join("; ")); return l.config; })();
const gen = () => generateCases(cfg, { families: ["CRASH"] });
const recovery = (): PlannedCase[] => gen().cases.filter((c) => c.recovery !== undefined);
const byId = (id: string): PlannedCase => { const c = recovery().find((x) => x.case_id === id); expect(c, id).toBeDefined(); return c!; };
const without = (k: string): Record<string, unknown> => { const c = structuredClone(RECOVERY_CONFIG) as Record<string, unknown>; delete c[k]; return c; };

describe("restart-replay generation", () => {
  it("is opt-in and deterministic: nothing without CRASH; the same cases twice", () => {
    expect(generateCases(cfg).cases.some((c) => c.recovery !== undefined)).toBe(false);
    expect(generateCases(cfg, { families: ["TOKEN", "COLLISION", "WEBHOOK"] }).cases.some((c) => c.recovery !== undefined)).toBe(false);
    expect(casesHash(gen().cases)).toBe(casesHash(gen().cases));
    // a restart-replay case id alone (without CRASH named, as every MCP tool calls it until step 8) selects nothing
    expect(generateCases(cfg, { case_ids: recovery().map((c) => c.case_id) }).cases).toEqual([]);
  });

  it("generates CRASH-012..018 from the 9a/9b/9c declarations and the crash block", () => {
    const got = recovery().map((c) => [c.case_id, c.recovery!.crash_id, c.recovery!.kind, c.strategy_id]);
    expect(got).toEqual(expect.arrayContaining([
      ["CRASH:me:restart:TOKEN:me:reuse:after:logout", "CRASH-013", "derived", "ADV-CRASH-RESTART-REPLAY"],
      ["CRASH:create_order:restart:COLLISION:create_order:idem:same", "CRASH-014", "derived", "ADV-CRASH-RESTART-REPLAY"],
      ["CRASH:charge:restart:COLLISION:charge:idem:same", "CRASH-014", "derived", "ADV-CRASH-RESTART-REPLAY"],
      ["CRASH:hook:restart:WEBHOOK:hook:webhook:duplicate", "CRASH-017", "derived", "ADV-CRASH-RESTART-REPLAY"],
      ["CRASH:notes_durable:recovery:durable:notes_durable", "CRASH-012", "durable", "ADV-CRASH-DURABLE"],
      ["CRASH:lock_durable:recovery:durable:lock_durable", "CRASH-012", "durable", "ADV-CRASH-DURABLE"],
      ["CRASH:stall_durable:recovery:durable:stall_durable", "CRASH-012", "durable", "ADV-CRASH-DURABLE"],
      ["CRASH:demotion:recovery:authz:demotion", "CRASH-015", "authz_change", "ADV-CRASH-AUTHZ"],
      ["CRASH:transfer_atomic:recovery:atomic:transfer_atomic", "CRASH-018", "atomic", "ADV-CRASH-ATOMIC"],
      ["CRASH:charge_atomic:recovery:atomic:charge_atomic", "CRASH-018", "atomic", "ADV-CRASH-ATOMIC"],
      ["CRASH:charge_atomic:recovery:retry:charge_atomic", "CRASH-016", "retry", "ADV-CRASH-RETRY"],
    ]));
    expect(got).toHaveLength(11);
    // the one atomic request without an idempotency key gets no CRASH-016 case, with an explicit record
    expect(gen().skipped.filter((s) => s.family === "CRASH" && s.reason.includes("CRASH-016")).map((s) => s.request_id)).toEqual(["transfer_atomic"]);
  });

  it("derived cases: the source steps with a kill step right before the judged step; the source oracle inputs shifted, not changed", () => {
    const src = generateCases(cfg).cases.find((c) => c.case_id === "TOKEN:me:reuse:after:logout")!;
    const c = byId("CRASH:me:restart:TOKEN:me:reuse:after:logout");
    expect(c.steps).toHaveLength(src.steps.length + 1);
    expect(c.steps[src.judged]).toMatchObject({ kill: true, method: KILL_METHOD, request_id: KILL_REQUEST_ID, exit_watch_ms: CRASH_EXIT_WATCH_MS, body: null });
    expect(c.judged).toBe(src.judged + 1);
    expect(c.steps[c.judged]).toEqual({ ...src.steps[src.judged], liveness: true, exit_watch_ms: CRASH_EXIT_WATCH_MS });
    expect(c.control_step).toBe(src.control_step! + 1);
    expect([c.expectation, c.effect, c.principal, c.test_class, c.depends_on_baseline]).toEqual([src.expectation, src.effect, src.principal, src.test_class, src.depends_on_baseline]);
    expect(c.recovery).toEqual({ crash_id: "CRASH-013", kind: "derived", crash_point: "between_steps", kill_step: src.judged, exit_watch_ms: CRASH_EXIT_WATCH_MS,
      must_succeed: [0], judged_checks: true, source: { case_id: src.case_id, family: "TOKEN", variant: "reuse:after:logout" } });
    // the webhook duplicate keeps its signing (timestamp reuse) and its probes around the judged step
    const w = byId("CRASH:hook:restart:WEBHOOK:hook:webhook:duplicate");
    expect(w.steps.map((s) => s.method)).toEqual(["POST", "KILL", "POST"]);
    expect(w.steps[2]!.sign).toMatchObject({ ts: "reuse" });
    expect([w.expectation, w.prior_required, w.probe_span, w.probe_ids]).toEqual(["NO_EFFECT", true, undefined, undefined]);
  });

  it("crash block cases: durable, authorization change, atomic and retry layouts", () => {
    const d = byId("CRASH:notes_durable:recovery:durable:notes_durable");
    expect(d.steps.map((s) => s.method)).toEqual(["GET", "POST", "GET", "KILL", "GET"]);
    expect(d.recovery).toMatchObject({ kill_step: 3, must_succeed: [1], judged_checks: false,
      probe_steps: [{ step: 0, probe: "notes", phase: "initial" }, { step: 2, probe: "notes", phase: "before" }, { step: 4, probe: "notes", phase: "after" }] });
    expect([d.judged, d.expectation, d.probe_ids]).toEqual([4, "RECOVERY_DURABLE", []]);
    const a = byId("CRASH:demotion:recovery:authz:demotion");
    expect(a.steps.map((s) => `${s.method} ${s.target}`)).toEqual(["GET /report", "POST /demote", "GET /report", "KILL ", "GET /report"]);
    expect(a.recovery).toMatchObject({ kill_step: 3, must_succeed: [0, 1], authz: { pre_check: 0, control: 2 }, judged_checks: true });
    expect(a.steps[4]).toMatchObject({ liveness: true, exit_watch_ms: CRASH_EXIT_WATCH_MS });
    const t = byId("CRASH:transfer_atomic:recovery:atomic:transfer_atomic");
    expect(t.steps.map((s) => s.method)).toEqual(["GET", "POST", "GET"]);
    expect(t.steps[1]).toMatchObject({ kill_on_dep_hit: "ledger", exit_watch_ms: CRASH_EXIT_WATCH_MS });
    expect(t.recovery).toMatchObject({ crash_point: "dependency_hit", kill_step: 1, judged_checks: false });
    expect(t.recovery!.reference!.steps.map((s) => s.method)).toEqual(["GET", "POST", "GET"]);
    expect(t.recovery!.reference!.steps[1]!.kill_on_dep_hit).toBeUndefined();
    const r = byId("CRASH:charge_atomic:recovery:retry:charge_atomic");
    expect(r.steps.map((s) => s.method)).toEqual(["GET", "POST", "POST", "GET"]);
    expect([r.judged, r.recovery!.retry_step, r.steps[2]!.kill_on_dep_hit, r.steps[2]!.liveness]).toEqual([2, 2, undefined, true]);
    expect(r.steps[2]!.headers["Idempotency-Key"]).toBe(r.steps[1]!.headers["Idempotency-Key"]);
  });

  it("without a crash block: explicit NOT_PERFORMED records for CRASH-012/015/016/018, never silence", () => {
    const l = compile(without("crash"));
    const g = generateCases(l.config!, { families: ["CRASH"] });
    const rs = g.skipped.filter((s) => s.request_id === "crash" && /^NOT_PERFORMED: CRASH-01\d/.test(s.reason)).map((s) => s.reason.slice(15, 24)).sort();
    expect(rs).toEqual(["CRASH-012", "CRASH-015", "CRASH-016", "CRASH-018"]);
    expect(g.cases.filter((c) => c.recovery !== undefined).map((c) => c.recovery!.crash_id).sort()).toEqual(["CRASH-013", "CRASH-014", "CRASH-014", "CRASH-017"]);
  });

  it("the window is configurable within bounds; out of range is INVALID", () => {
    const set = (v: number) => compile({ ...RECOVERY_CONFIG, crash: { ...RECOVERY_CONFIG.crash, exit_watch_ms: v } });
    const c = set(2500).config!;
    expect(generateCases(c, { families: ["CRASH"] }).cases.filter((x) => x.recovery !== undefined).every((x) => x.recovery!.exit_watch_ms === 2500)).toBe(true);
    expect(set(50).status).toBe("INVALID");
    expect(set(5001).status).toBe("INVALID");
  });
});

describe("crash block cross-checks", () => {
  const bad = (crash: unknown) => compile({ ...RECOVERY_CONFIG, crash }).problems.join(" | ");
  it("rejects unknown ids, crash points that do not exist and duplicated ids", () => {
    expect(bad({ durable_probes: [{ id: "x", setup: ["nope"], probes: ["notes"] }] })).toMatch(/unknown request 'nope'/);
    expect(bad({ durable_probes: [{ id: "x", setup: ["create_note"], probes: ["nope"] }] })).toMatch(/unknown state probe 'nope'/);
    expect(bad({ durable_probes: [{ id: "x", setup: ["notes"], probes: ["notes"] }] })).toMatch(/no setup request has effect 'write'/);
    expect(bad({ atomic_requests: [{ id: "x", request: "create_note", probes: ["notes"] }] })).toMatch(/declares no dependency/);
    expect(bad({ atomic_requests: [{ id: "x", request: "accounts", probes: ["accounts"] }] })).toMatch(/must have effect 'write'/);
    expect(bad({ authz_changes: [{ id: "x", check: "report", change: "report" }] })).toMatch(/check and change must be different/);
    expect(bad({ authz_changes: [{ id: "me", check: "report", change: "demote" }] })).toMatch(/id 'me' is declared more than once/);
    expect(compile({ ...RECOVERY_CONFIG, crash: { kill_now: true } }).status).toBe("INVALID");
  });
});

/* ---------- recovery oracle ---------- */

const ok = (status: number, body = "{}"): StepObservation => ({ status, body, body_bytes: body.length, truncated: false, error: null, target_exited: false, live_after: null });
const base = judge({ expectation: "SUCCEED", family: "CRASH", request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["a"] }, principal: "a",
  observation: ok(200), state_before: null, state_after: null, baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true }).evidence;
const gate = { baseline_ok: true, target_started: true };
const ready = { ready: true, ready_ms: 120, exited: false, watch: { window_ms: 1000, exited: false, before_window: false, after_ms: null } };
const crash = (o: Partial<RecoveryObservation["crash"]> = {}): RecoveryObservation["crash"] => ({ point: "between_steps", reported: true, fired: true, reason: null, restart: ready, ...o });
const pr = (probe: string, phase: ProbeReading["phase"], hash: string | null): ProbeReading => ({ step: 0, probe, phase, hash, unreadable: hash === null ? "answered 500" : null });
const obsOf = (o: Partial<RecoveryObservation> = {}): RecoveryObservation => ({
  crash: crash(), must_succeed: [{ step: 0, ok: true, status: 201, error: null }], judged: { ...ok(200), live_after: true },
  judged_watch: { window_ms: 1000, exited: false, before_window: false, after_ms: null }, live_ms: 4, probes: [], exits: [], ...o,
});
const plan = (kind: RecoveryPlan["kind"], o: Partial<RecoveryPlan> = {}): RecoveryPlan => ({
  crash_id: kind === "durable" ? "CRASH-012" : kind === "authz_change" ? "CRASH-015" : kind === "atomic" ? "CRASH-018" : kind === "retry" ? "CRASH-016" : "CRASH-013",
  kind, crash_point: kind === "atomic" || kind === "retry" ? "dependency_hit" : "between_steps", kill_step: 1, exit_watch_ms: 1000, must_succeed: [0],
  judged_checks: kind !== "durable" && kind !== "atomic", ...o,
});
const run = (p: RecoveryPlan, x: RecoveryObservation): OracleOutcome => withRecovery(judgeRecovery(p, x, gate, base), p, x);
const head = (o: OracleOutcome): [string, string] => [o.verdict, o.reasons[0]!.split(":")[0]!];

describe("recovery oracle: CRASH-012 durable", () => {
  const probes = (i: string, b: string | null, a: string | null): ProbeReading[] => [pr("n", "initial", i), pr("n", "before", b), pr("n", "after", a)];
  const p = plan("durable");
  it("PASS only when the setup's effect was observed and survives the restart", () => {
    expect(head(run(p, obsOf({ probes: probes("h0", "h1", "h1") })))).toEqual(["PASS", "durable probe(s) unchanged across the CDAS kill and restart (1 probe(s); setup effect observed before the crash)"]);
    const lost = run(p, obsOf({ probes: probes("h0", "h1", "h0") }));
    expect(head(lost)).toEqual(["FAIL", "RECOVERY_STATE_CHANGED (CRASH-012)"]);
    expect(lost.reasons[0]).toMatch(/state created by the setup is gone/);
    expect(head(run(p, obsOf({ probes: probes("h0", "h1", "h2") })))).toEqual(["FAIL", "RECOVERY_STATE_CHANGED (CRASH-012)"]);
    expect(head(run(p, obsOf({ probes: probes("h0", "h0", "h0") })))).toEqual(["INCONCLUSIVE", "DURABLE_STATE_NOT_EXERCISED"]);
    expect(head(run(p, obsOf({ probes: probes("h0", "h1", null) })))).toEqual(["INCONCLUSIVE", "DURABLE_PROBE_UNREADABLE"]);
  });
});

describe("recovery oracle: CRASH-015 authorization change", () => {
  const p = plan("authz_change", { kill_step: 3, must_succeed: [0, 1], authz: { pre_check: 0, control: 2 } });
  const x = (pre: StepObservation | null, control: StepObservation | null, after: StepObservation) => obsOf({ authz: { pre, control }, judged: { ...after, live_after: true } });
  it("accepted after the restart while rejected before it: FAIL; still rejected: PASS", () => {
    expect(head(run(p, x(ok(200), ok(403), ok(200))))).toEqual(["FAIL", "AUTHZ_STATE_LOST_AFTER_RESTART (CRASH-015)"]);
    expect(head(run(p, x(ok(200), ok(403), ok(403))))).toEqual(["PASS", "the check is still rejected after the restart (403; 403 before the crash)"]);
    expect(head(run(p, x(ok(200), ok(403), ok(500))))).toEqual(["FAIL", "SERVER_ERROR"]);
    expect(head(run(p, x(ok(200), ok(403), ok(302))))).toEqual(["INCONCLUSIVE", "REDIRECT_NOT_PROOF_OF_ACCEPTANCE"]);
  });
  it("an ineffective change or a check that never succeeded proves nothing about the restart", () => {
    expect(head(run(p, x(ok(200), ok(200), ok(200))))).toEqual(["INCONCLUSIVE", "AUTHZ_CHANGE_NOT_EFFECTIVE_BEFORE_CRASH"]);
    expect(head(run(p, x(ok(403), ok(403), ok(403))))).toEqual(["INCONCLUSIVE", "AUTHZ_CHECK_NOT_ALLOWED_BEFORE_CHANGE"]);
    expect(head(run(p, x(ok(200), null, ok(403))))).toEqual(["INCONCLUSIVE", "AUTHZ_CONTROL_NOT_OBSERVED"]);
  });
});

describe("recovery oracle: CRASH-018 atomic and CRASH-016 retry", () => {
  const ref = (i: string, a: string, o: Partial<NonNullable<RecoveryObservation["reference"]>> = {}): NonNullable<RecoveryObservation["reference"]> =>
    ({ started: true, request: ok(200), request_ok: true, probes: [pr("acc", "initial", i), pr("acc", "after", a)], ...o });
  const within = (i: string, a: string | null) => [pr("acc", "initial", i), pr("acc", "after", a)];
  const crashed = { point: "dependency_hit" as const };
  const pa = plan("atomic");
  const xa = (after: string | null, r = ref("h0", "hDone")) => obsOf({ crash: crash(crashed), judged: null, judged_watch: null, probes: within("h0", after), reference: r });
  it("atomic: untouched or completed PASS, anything else FAIL", () => {
    expect(head(run(pa, xa("h0")))).toEqual(["PASS", "the crash at the dependency call left the declared probe(s) untouched after the restart (no partial effect)"]);
    expect(head(run(pa, xa("hDone")))).toEqual(["PASS", "after the crash at the dependency call and the restart the declared probe(s) equal one completed run (no partial effect)"]);
    expect(head(run(pa, xa("hHalf")))).toEqual(["FAIL", "PARTIAL_TRANSACTION_AFTER_RESTART (CRASH-018)"]);
  });
  it("atomic: no usable reference or probe is never a PASS", () => {
    expect(head(run(pa, xa("h0", ref("h0", "h0"))))).toEqual(["INCONCLUSIVE", "ATOMIC_EFFECT_NOT_OBSERVABLE"]);
    expect(head(run(pa, xa("h0", ref("hX", "hDone"))))).toEqual(["INCONCLUSIVE", "REFERENCE_NOT_COMPARABLE"]);
    expect(head(run(pa, xa("h0", ref("h0", "hDone", { request_ok: false, request: ok(503) }))))).toEqual(["INCONCLUSIVE", "REFERENCE_RUN_FAILED"]);
    expect(head(run(pa, xa("h0", ref("h0", "hDone", { started: false }))))).toEqual(["INCONCLUSIVE", "REFERENCE_RUN_NOT_PERFORMED"]);
    expect(head(run(pa, xa(null)))).toEqual(["INCONCLUSIVE", "RECOVERY_PROBE_UNREADABLE"]);
    expect(head(run(pa, obsOf({ crash: crash({ ...crashed, fired: false, reason: "DEPENDENCY_NOT_CALLED", restart: null }), judged: null, probes: within("h0", "hDone"), reference: ref("h0", "hDone") }))))
      .toEqual(["INCONCLUSIVE", "CRASH_POINT_NOT_REACHED"]);
  });
  const pr2 = plan("retry", { kill_step: 1, retry_step: 2 });
  const xr = (after: string, status = 201) => obsOf({ crash: crash(crashed), judged: { ...ok(status), live_after: true }, probes: within("h0", after), reference: ref("h0", "hOne") });
  it("retry: one completed run PASS, a duplicate FAIL, untouched INCONCLUSIVE, 5xx FAIL", () => {
    expect(head(run(pr2, xr("hOne")))).toEqual(["PASS", "one effect"]);
    expect(head(run(pr2, xr("hTwo")))).toEqual(["FAIL", "DUPLICATE_SIDE_EFFECT_AFTER_CRASH_RETRY (CRASH-016)"]);
    expect(head(run(pr2, xr("h0")))).toEqual(["INCONCLUSIVE", "RETRY_WITHOUT_OBSERVED_EFFECT"]);
    expect(head(run(pr2, xr("hOne", 500)))).toEqual(["FAIL", "SERVER_ERROR"]);
  });
});

describe("recovery checks (overlay): crash point, restart, explicit exit window, readiness", () => {
  const p = plan("derived", { source: { case_id: "X", family: "TOKEN", variant: "reuse:second_use" } });
  const pass: OracleOutcome = { verdict: "PASS", reasons: ["rejected with 401"], evidence: base };
  const failed: OracleOutcome = { verdict: "FAIL", reasons: ["REVOKED_CREDENTIAL_ACCEPTED: x"], evidence: base };
  const inc: OracleOutcome = { verdict: "INCONCLUSIVE", reasons: ["NO_RESPONSE: x"], evidence: base };
  const ov = (o: OracleOutcome, x: RecoveryObservation) => head(withRecovery(o, p, x));
  it("everything observed: the source verdict stands and the evidence is attached", () => {
    const o = withRecovery(pass, p, obsOf());
    expect(o.verdict).toBe("PASS");
    expect(o.evidence.recovery).toMatchObject({ crash_id: "CRASH-013", kind: "derived", source_case: "X", exit_watch_ms: 1000, crash_point: { fired: true, restart: { ready: true } } });
  });
  it("restart failures: exited on its own FAIL; not ready but running INCONCLUSIVE (no response alone is not proof)", () => {
    expect(ov(pass, obsOf({ crash: crash({ restart: { ready: false, ready_ms: 300, exited: true } }) }))).toEqual(["FAIL", "RESTART_FAILED"]);
    expect(ov(pass, obsOf({ crash: crash({ restart: { ready: false, ready_ms: 4000, exited: false } }) }))).toEqual(["INCONCLUSIVE", "RESTART_NOT_READY"]);
    expect(ov(failed, obsOf({ crash: crash({ restart: { ready: false, ready_ms: 4000, exited: false } }) }))[0]).toBe("FAIL");
  });
  it("delayed exits inside the explicit window FAIL; outside the window nothing is claimed; a missing window withholds PASS", () => {
    expect(ov(pass, obsOf({ crash: crash({ restart: { ...ready, watch: { window_ms: 1000, exited: true, before_window: false, after_ms: 250 } } }) }))).toEqual(["FAIL", "RESTARTED_TARGET_EXITED"]);
    const late = withRecovery(pass, p, obsOf({ judged_watch: { window_ms: 1000, exited: true, before_window: false, after_ms: 300 } }));
    expect(head(late)).toEqual(["FAIL", "DELAYED_EXIT_AFTER_REPLAY"]);
    expect(late.reasons[0]).toMatch(/exited on its own \(explicit observation window 1000 ms\)/);
    expect(ov(pass, obsOf({ judged_watch: null }))).toEqual(["INCONCLUSIVE", "EXIT_WATCH_NOT_REPORTED"]);
    expect(ov(pass, obsOf({ crash: crash({ restart: { ready: true, ready_ms: 1 } }) }))).toEqual(["INCONCLUSIVE", "EXIT_WATCH_NOT_REPORTED"]);
  });
  it("readiness after the replay: unanswered while running INCONCLUSIVE (never FAIL by itself); not made INCONCLUSIVE", () => {
    expect(ov(pass, obsOf({ judged: { ...ok(200), live_after: false } }))).toEqual(["INCONCLUSIVE", "READINESS_UNANSWERED_AFTER_REPLAY"]);
    expect(ov(pass, obsOf({ judged: { ...ok(200), live_after: null } }))).toEqual(["INCONCLUSIVE", "READINESS_RECHECK_NOT_MADE"]);
  });
  it("crash point not reached or not reported, or a step before it failed: never PASS", () => {
    expect(ov(pass, obsOf({ crash: crash({ fired: false, reason: "TARGET_ALREADY_EXITED", restart: null }) }))).toEqual(["INCONCLUSIVE", "CRASH_POINT_NOT_REACHED"]);
    expect(ov(pass, obsOf({ crash: crash({ reported: false, fired: false, restart: null }) }))).toEqual(["INCONCLUSIVE", "CRASH_POINT_NOT_REPORTED"]);
    expect(ov(pass, obsOf({ must_succeed: [{ step: 0, ok: false, status: 401, error: null }] }))).toEqual(["INCONCLUSIVE", "PRE_CRASH_STEP_FAILED"]);
  });
  it("never upgrades: FAIL stays FAIL, INCONCLUSIVE stays INCONCLUSIVE, NOT_PERFORMED stays NOT_PERFORMED", () => {
    expect(ov(failed, obsOf())).toEqual(["FAIL", "REVOKED_CREDENTIAL_ACCEPTED"]);
    expect(ov(inc, obsOf())).toEqual(["INCONCLUSIVE", "NO_RESPONSE"]);
    expect(withRecovery({ verdict: "NOT_PERFORMED", reasons: ["TARGET_NOT_READY: x"], evidence: base }, p, obsOf({ crash: crash({ restart: { ready: false, ready_ms: 1, exited: true } }) })).verdict).toBe("NOT_PERFORMED");
  });
  it("the recovery expectations are judged only by the recovery oracle (judge() fails closed)", () => {
    for (const e of ["RECOVERY_DURABLE", "AUTHZ_PRESERVED", "RECOVERY_ATOMIC", "RECOVERY_RETRY"] as const)
      expect(judge({ expectation: e, family: "CRASH", request: { effect: "write", expect_status: [200], protected_values: [], allowed: ["a"] }, principal: "a",
        observation: ok(200), state_before: null, state_after: null, baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true }).verdict).toBe("NOT_PERFORMED");
  });
  it("R4: the classifier record attached to a recovery outcome never changes its verdict or reasons", () => {
    const o = run(plan("durable"), obsOf({ probes: [pr("n", "initial", "a"), pr("n", "before", "b"), pr("n", "after", "b")] }));
    const rec = classifyCrash({ exit: { observed_at: "s", phase: "exit_watch", exit_code: 1, signal: null, killed_by_cdas: false, uptime_ms: 5, stderr_tail: "Error: x", stderr_bytes: 8, stderr_markers: ["Error: x"], oom_kill_delta: 0, oom_source: "cgroup" },
      generator: null, request: { error: null, status: 200 }, liveness: { checked: true, live_after: true, latency_ms: 3, request_timeout_ms: 3000 } });
    const w = attachCrashEvidence(o, rec);
    expect([w.verdict, w.reasons]).toEqual([o.verdict, o.reasons]);
    expect(w.evidence.crash?.verdict_authority).toBe("NONE");
  });
  it("judgeRecovery: baseline not passed INCONCLUSIVE; target not started NOT_PERFORMED", () => {
    expect(judgeRecovery(plan("durable"), obsOf(), { baseline_ok: false, target_started: true }, base).verdict).toBe("INCONCLUSIVE");
    expect(judgeRecovery(plan("durable"), obsOf(), { baseline_ok: true, target_started: false }, base).verdict).toBe("NOT_PERFORMED");
  });
});

describe("Stage 9d Step 5 review checkpoint items", () => {
  it("item 1: readiness semantics reconciliation (unanswered, unhealthy, confirmed exit, missing evidence)", () => {
    const p = plan("derived", { judged_checks: true });
    const passOutcome: OracleOutcome = { verdict: "PASS", reasons: ["ok"], evidence: base };

    // Unanswered check: INCONCLUSIVE (never FAIL by itself)
    const unans = withRecovery(passOutcome, p, obsOf({ judged: { ...ok(200), live_after: false, live_exited: false } }));
    expect(unans.verdict).toBe("INCONCLUSIVE");
    expect(unans.reasons[0]).toMatch(/READINESS_UNANSWERED_AFTER_REPLAY/);

    // Explicit unhealthy response: FAIL
    const unhealth = withRecovery(passOutcome, p, obsOf({ judged: { ...ok(200), live_after: true, live_status: 503, ready_status: 200 } }));
    expect(unhealth.verdict).toBe("FAIL");
    expect(unhealth.reasons[0]).toMatch(/READINESS_UNHEALTHY_AFTER_REPLAY/);

    // Confirmed process exit: FAIL
    const exit = withRecovery(passOutcome, p, obsOf({ judged: { ...ok(200), live_after: false, live_exited: true } }));
    expect(exit.verdict).toBe("FAIL");
    expect(exit.reasons[0]).toMatch(/READINESS_LOST_AFTER_REPLAY/);

    // Missing evidence (not made): blocks PASS -> INCONCLUSIVE
    const notMade = withRecovery(passOutcome, p, obsOf({ judged: { ...ok(200), live_after: null } }));
    expect(notMade.verdict).toBe("INCONCLUSIVE");
    expect(notMade.reasons[0]).toMatch(/READINESS_RECHECK_NOT_MADE/);
  });

  it("item 2 & 6: restart coverage inventory records properties, crash points and boundaries", () => {
    const res = gen();
    const cov = res.recovery_coverage;
    expect(cov).not.toBeNull();
    expect(cov!.schema).toBe(RECOVERY_COVERAGE_SCHEMA);
    expect(cov!.properties.length).toBeGreaterThan(0);
    for (const prop of cov!.properties) {
      expect(["PERFORMED", "NOT_PERFORMED"]).toContain(prop.status);
      expect(prop.crash_points.map((cp) => cp.point).sort()).toEqual(["between_steps", "dependency_hit"]);
    }
    // not_replayed records
    expect(cov!.not_replayed.length).toBeGreaterThan(0);
    expect(cov!.not_replayed.every((nr) => nr.status === "NOT_PERFORMED")).toBe(true);
    // boundaries
    expect(cov!.boundaries.length).toBeGreaterThanOrEqual(4);

    // finalizeCoverage filters down to kept cases
    const kept = new Set([cov!.properties[0]!.cases[0]?.case_id].filter(Boolean));
    const fin = finalizeCoverage(cov!, kept);
    expect(fin.properties[0]?.status).toBe("PERFORMED");
  });

  it("item 3: CRASH-016 retry with no applied effect yields INCONCLUSIVE and preserves completion evidence", () => {
    const pr2 = plan("retry", { kill_step: 1, retry_step: 2 });
    const ref = { started: true, request: ok(200), request_ok: true, probes: [pr("acc", "initial", "h0"), pr("acc", "after", "hOne")] };
    const crashed = { point: "dependency_hit" as const };
    const xr = obsOf({ crash: crash(crashed), judged: { ...ok(200), live_after: true }, probes: [pr("acc", "initial", "h0"), pr("acc", "after", "h0")], reference: ref });
    const outcome = run(pr2, xr);
    expect(outcome.verdict).toBe("INCONCLUSIVE");
    expect(outcome.reasons[0]).toMatch(/RETRY_WITHOUT_OBSERVED_EFFECT/);
    expect(outcome.evidence.recovery?.retry).toEqual({
      status: 200,
      error: null,
      completion_state: "UNTOUCHED",
    });
  });

  it("item 5: probe reading preserves declared ignored_pointers in evidence", () => {
    const pReading = probeReading(0, "test_probe", "after", ok(200, '{"id":"gen-1","val":1}'), () => "hash123", ["/id"]);
    expect(pReading.ignored_pointers).toEqual(["/id"]);
    expect(pReading.hash).toBe("hash123");
  });

  it("item 7: misleading reason text corrected to STATE_PROBE_UNREADABLE when probes unavailable", () => {
    const outcome = judge({
      expectation: "REPLAY_NO_EFFECT",
      family: "WORKFLOW",
      request: { effect: "write", expect_status: [200], protected_values: [], allowed: ["a"] },
      principal: "a",
      observation: ok(200),
      state_before: null,
      state_after: null,
      state_unavailable: "probe 'my_probe' before the judged step got no response (TIMEOUT)",
      baseline_ok: true,
      target_started: true,
      error_code_pointer: undefined,
      prior_steps_ok: true,
    });
    expect(outcome.verdict).toBe("INCONCLUSIVE");
    expect(outcome.reasons[0]).toMatch(/^STATE_PROBE_UNREADABLE \(declared state probe evidence unavailable: probe 'my_probe' before the judged step got no response \(TIMEOUT\)\)/);
    expect(outcome.reasons[0]).not.toMatch(/no declared state probe/);
  });
});

