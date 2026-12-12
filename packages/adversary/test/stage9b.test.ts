import { describe, expect, it } from "vitest";
import { SESSION_CONFIG, WORKFLOW_CONFIG } from "./workflowFixture.js";
import {
  captureMark, compileAdversaryConfig, crossScopeObservation, generateCases, judge, judgeRace, serialOrders, STRATEGIES,
  type AdversaryConfig, type CrossScopePlan, type OracleInput, type PlannedCase, type RaceRun, type StepObservation,
} from "../src/index.js";

/* ---------- Step 1: the CROSS_SCOPE_DISTINCT oracle (pure: crossScopeObservation + judge) ---------- */

// A: the first principal's record (tenant T1); B: a separate record with the same unique value in the other principal's tenant (T2).
const A = { name: "apollo", tenant: "T1", owner: "alice", key: "key-alice-apollo" };
const B = { name: "apollo", tenant: "T2", owner: "bob", key: "key-bob-apollo" };
const OTHER = { name: "zeus", tenant: "T2", owner: "bob", key: "key-bob-zeus" };
const ALL: CrossScopePlan = {
  probe: "projects", items: "/items", match_pointer: "/name", scope_pointer: "/tenant", record_pointers: ["/owner", "/key"],
  coverage: "all_scopes", value: "apollo", first_scope: "T1", other_scope: "T2",
};
/** Declared first_scope without a scope pointer: the probe shows only the first principal's records. */
const FIRST_ONLY: CrossScopePlan = { probe: "projects", items: "/items", match_pointer: "/name", record_pointers: ["/owner", "/key"], coverage: "first_scope", value: "apollo", first_scope: "T1", other_scope: "T2" };
const probe = (items: unknown[], status = 200, truncated = false): { status: number; body: string; truncated: boolean } =>
  ({ status, body: JSON.stringify({ items }), truncated });
const obs = (status: number, body: unknown = B): StepObservation =>
  ({ status, body: JSON.stringify(body), body_bytes: JSON.stringify(body).length, truncated: false, error: null, target_exited: false });

/** The judged step: principal bob (tenant T2, allowed) sends alice's declared body; alice's record declares one protected value. */
function crossCase(o: {
  plan?: CrossScopePlan | null; before?: unknown[] | ReturnType<typeof probe> | null; after?: unknown[] | ReturnType<typeof probe> | null;
  status?: number; body?: unknown; protectedValues?: string[]; prior?: boolean; stateless?: boolean;
}): ReturnType<typeof judge> {
  const before = o.before === undefined ? probe([A]) : o.before === null ? undefined : Array.isArray(o.before) ? probe(o.before) : o.before;
  const after = o.after === undefined ? probe([A, B]) : o.after === null ? undefined : Array.isArray(o.after) ? probe(o.after) : o.after;
  const plan = o.plan === undefined ? ALL : o.plan;
  const pv = o.protectedValues ?? ["key-alice-apollo"];
  const i: OracleInput = {
    expectation: "CROSS_SCOPE_DISTINCT", family: "COLLISION", principal: "bob",
    request: { effect: "write", expect_status: [201], protected_values: pv, allowed: ["alice", "bob"] },
    observation: obs(o.status ?? 201, o.body ?? B),
    state_before: o.stateless ? null : before === undefined ? null : before.body, state_after: o.stateless ? null : after === undefined ? null : after.body,
    baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: o.prior ?? true, prior_required: true,
    ...(pv.length > 0 ? { extra_protected: pv } : {}),
    ...(plan !== null ? { cross_scope: crossScopeObservation(plan, before, after) } : {}),
  };
  return judge(i);
}
const v = (r: ReturnType<typeof judge>): string => `${r.verdict} ${r.reasons[0]!.split(":")[0]}`;

describe("Stage 9b CROSS_SCOPE_DISTINCT oracle: the four required scenarios", () => {
  it("limited probe: A's scope looks unchanged but the probe is declared first_scope -> INCONCLUSIVE LIMITED_PROBE", () => {
    // the probe only shows tenant T1: A intact, nothing else visible, whatever B got
    expect(v(crossCase({ plan: FIRST_ONLY, before: [A], after: [A] }))).toBe("INCONCLUSIVE LIMITED_PROBE");
    expect(crossCase({ plan: FIRST_ONLY, before: [A], after: [A] }).reasons[0]).toMatch(/absence of an observed change is not proof of non-interference/);
    // first_scope declared with a scope pointer: the data happens to show a separate T2 record, A intact, +1 exactly, protected values
    // declared and not returned. Still INCONCLUSIVE: CDAS never infers adequate coverage from observed data, only from the declaration.
    const r = crossCase({ plan: { ...ALL, coverage: "first_scope" }, before: [A], after: [A, B] });
    expect(v(r)).toBe("INCONCLUSIVE LIMITED_PROBE");
    expect(r.evidence.cross_scope).toMatchObject({ coverage: "first_scope", first_before: 1, first_after: 1, other_before: 0, other_after: 1, count_before: 1, count_after: 2 });
    // without a scope pointer every matching record counts as A's: two matches afterwards cannot be told apart
    expect(v(crossCase({ plan: FIRST_ONLY, before: [A], after: [A, B] }))).toBe("INCONCLUSIVE accepted with 201; the declared probe 'projects' now shows 2 records with the value in the first principal's scope");
  });

  it("proven overwrite: A's record gone or a declared value changed -> FAIL CROSS_SCOPE_OVERWRITE, whatever B's status", () => {
    const moved = { ...A, tenant: "T2", owner: "bob", key: "key-bob-apollo" };
    const rekeyed = { ...A, key: "key-bob-apollo" };
    const reowned = { ...A, owner: "bob" };
    for (const status of [200, 201, 204, 400, 403, 404, 409, 422]) {
      expect(v(crossCase({ status, after: [moved] })), `moved ${status}`).toBe("FAIL CROSS_SCOPE_OVERWRITE");
      expect(v(crossCase({ status, after: [] })), `deleted ${status}`).toBe("FAIL CROSS_SCOPE_OVERWRITE");
      expect(v(crossCase({ status, after: [rekeyed] })), `rekeyed ${status}`).toBe("FAIL CROSS_SCOPE_OVERWRITE");
      expect(v(crossCase({ status, after: [reowned, B] })), `reowned ${status}`).toBe("FAIL CROSS_SCOPE_OVERWRITE");
    }
    // a 4xx is not evidence that no side effect occurred
    expect(crossCase({ status: 409, after: [moved] }).reasons[0]).toMatch(/^CROSS_SCOPE_OVERWRITE: status 409; .*no longer shown/);
    expect(crossCase({ status: 403, after: [rekeyed] }).reasons[0]).toMatch(/^CROSS_SCOPE_OVERWRITE: status 403; declared value\(s\) of the first principal's record changed \(\/key\)/);
    expect(crossCase({ status: 201, after: [reowned, B] }).evidence.cross_scope!.altered).toEqual(["/owner"]);
    // A's record vanishing from A's scope is direct evidence even with a first_scope probe or no declared protected values
    expect(v(crossCase({ plan: FIRST_ONLY, after: [] }))).toBe("FAIL CROSS_SCOPE_OVERWRITE");
    expect(v(crossCase({ plan: FIRST_ONLY, after: [rekeyed] }))).toBe("FAIL CROSS_SCOPE_OVERWRITE");
    expect(v(crossCase({ protectedValues: [], after: [moved] }))).toBe("FAIL CROSS_SCOPE_OVERWRITE");
    // 5xx is a FAIL before the probe is consulted
    expect(v(crossCase({ status: 500, after: [moved] }))).toBe("FAIL SERVER_ERROR");
  });

  it("separate record: all_scopes probe, A intact, B's distinct record 0 -> 1, records +1, protected values not returned -> PASS", () => {
    const r = crossCase({});
    expect(v(r)).toBe("PASS accepted with 201; a separate record in the other principal's scope appeared (records 1 -> 2), the first record is intact in the declared all-scopes probe 'projects', and none of 1 declared protected value(s) of the first record was returned to the other principal");
    // the evidence carries the before/after cross-scope observation and the state hashes
    expect(r.evidence.cross_scope).toEqual({
      coverage: "all_scopes", probe: "projects", unreadable: null, first_before: 1, first_after: 1, other_before: 0, other_after: 1,
      count_before: 1, count_after: 2, altered: [], missing_pointers: [],
    });
    expect(r.evidence.state_before_sha256).toBe(probe([A]).body);
    expect(r.evidence.state_after_sha256).toBe(probe([A, B]).body);
    // unrelated records in other scopes do not disturb the identification
    expect(v(crossCase({ before: [OTHER, A], after: [B, OTHER, A] }))).toBe("PASS accepted with 201; a separate record in the other principal's scope appeared (records 2 -> 3), the first record is intact in the declared all-scopes probe 'projects', and none of 1 declared protected value(s) of the first record was returned to the other principal");
  });

  it("a separate record alone is not PASS: A's record must also be inaccessible to B (protected values declared and not returned)", () => {
    // B's response carries A's protected value: exposure, even though the probe shows a clean separate record
    const leaked = crossCase({ body: { ...B, existing: A.key } });
    expect(v(leaked)).toBe("FAIL CROSS_SCOPE_EXPOSURE");
    expect(leaked.evidence.protected_value_matches).toBe(1);
    // exposure also FAILs without any cross_scope declaration (Z3) and on a 4xx
    expect(v(crossCase({ plan: null, body: { error: "exists", key: A.key }, status: 409 }))).toBe("FAIL CROSS_SCOPE_EXPOSURE");
    // no protected values declared: inaccessibility cannot be established
    expect(v(crossCase({ protectedValues: [] }))).toBe("INCONCLUSIVE NO_PROTECTED_VALUES");
  });

  it("insufficient evidence: missing or unreadable probe, ambiguous identity, unexplained change -> INCONCLUSIVE", () => {
    // no declaration (Z3: the case is generated anyway; it can only FAIL on exposure or a 5xx, otherwise INCONCLUSIVE)
    expect(v(crossCase({ plan: null }))).toBe("INCONCLUSIVE NO_ADEQUATE_PROBE");
    // missing probe responses
    expect(crossCase({ before: null }).reasons[0]).toMatch(/^NO_ADEQUATE_PROBE: .*could not be read \(no before probe\)/);
    expect(crossCase({ after: null }).reasons[0]).toMatch(/^NO_ADEQUATE_PROBE: .*could not be read \(no after probe\)/);
    // unreadable probe responses
    expect(crossCase({ after: probe([A, B], 500) }).reasons[0]).toMatch(/after probe status 500/);
    expect(crossCase({ after: probe([A, B], 200, true) }).reasons[0]).toMatch(/after probe response truncated/);
    expect(crossCase({ after: { status: 200, body: "<html>", truncated: false } }).reasons[0]).toMatch(/after probe response is not JSON/);
    expect(crossCase({ before: { status: 200, body: JSON.stringify({ records: [A] }), truncated: false } }).reasons[0]).toMatch(/before probe has no array at \/items/);
    // ambiguous record identity: A's scope did not hold exactly one record with the value before, or holds two afterwards
    expect(crossCase({ before: [A, { ...A, owner: "carol", key: "key-carol-apollo" }], after: [A, { ...A, owner: "carol" }, B] }).reasons[0])
      .toMatch(/^NO_ADEQUATE_PROBE: .*showed 2 record\(s\) with the value in the first principal's scope before the request/);
    expect(v(crossCase({ before: [], after: [B] }))).toBe("INCONCLUSIVE NO_ADEQUATE_PROBE");
    expect(crossCase({ after: [A, { ...A, owner: "carol" }] }).reasons[0]).toMatch(/now shows 2 records with the value in the first principal's scope/);
    // unexplained state changes: B's scope did not go 0 -> 1, or the total moved by other than +1
    expect(v(crossCase({ after: [A, B, OTHER] }))).toBe("INCONCLUSIVE UNEXPLAINED_STATE_CHANGE");
    expect(v(crossCase({ after: [A, OTHER] }))).toBe("INCONCLUSIVE UNEXPLAINED_STATE_CHANGE");
    expect(v(crossCase({ before: [A, B], after: [A, B, B] }))).toBe("INCONCLUSIVE UNEXPLAINED_STATE_CHANGE");
    // unchanged state: no separate record shown (Z1)
    expect(v(crossCase({ after: [A] }))).toBe("INCONCLUSIVE NO_DISTINCT_RECORD");
    // a state probe that did not answer before or after the request
    expect(crossCase({ stateless: true }).reasons[0]).toMatch(/a declared state probe did not answer before or after the request/);
    // the first creation failed: nothing to collide with
    expect(v(crossCase({ prior: false }))).toBe("INCONCLUSIVE PRIOR_STEP_FAILED");
  });

  it("review fix: a declared record pointer missing from A's baseline record is never 'unchanged' -> INCONCLUSIVE, never PASS", () => {
    // /secret is declared but absent from A both before and after; every other PASS condition holds (all_scopes, A intact on the
    // other pointers, B 0 -> 1, records +1, protected values declared and not returned). Before the fix this was PASS.
    const plan: CrossScopePlan = { ...ALL, record_pointers: ["/owner", "/key", "/secret"] };
    const r = crossCase({ plan });
    expect(v(r)).toBe("INCONCLUSIVE MISSING_RECORD_POINTER");
    expect(r.reasons[0]).toMatch(/^MISSING_RECORD_POINTER: declared record pointer\(s\) \/secret absent from the first principal's record in the declared probe 'projects' before the request/);
    expect(r.evidence.cross_scope).toMatchObject({ missing_pointers: ["/secret"], altered: [], first_before: 1, first_after: 1, other_before: 0, other_after: 1 });
    // absent before, present after: still not observable from the baseline -> INCONCLUSIVE (not PASS, not a change of an observed value)
    expect(v(crossCase({ plan, after: [{ ...A, secret: "s" }, B] }))).toBe("INCONCLUSIVE MISSING_RECORD_POINTER");
    // a 4xx with a missing pointer does not claim the first record is intact
    const rej = crossCase({ plan, status: 409, body: { error: "x" }, after: [A] });
    expect(v(rej)).toBe("INCONCLUSIVE CROSS_SCOPE_REJECTED");
    expect(rej.reasons[0]).not.toMatch(/the first record is intact/);
    expect(rej.reasons[0]).toMatch(/MISSING_RECORD_POINTER/);
    // FAIL is preserved: A's record disappears, or a value observed before changes, whatever pointer is missing
    expect(v(crossCase({ plan, after: [B] }))).toBe("FAIL CROSS_SCOPE_OVERWRITE");
    expect(v(crossCase({ plan, after: [{ ...A, key: "key-bob-apollo" }, B] }))).toBe("FAIL CROSS_SCOPE_OVERWRITE");
    // user decision: present before, gone after (A's record still shown) is a change of an observed value -> FAIL
    const noKey = { name: A.name, tenant: A.tenant, owner: A.owner };
    const gone = crossCase({ after: [noKey, B] });
    expect(v(gone)).toBe("FAIL CROSS_SCOPE_OVERWRITE");
    expect(gone.evidence.cross_scope!.altered).toEqual(["/key"]);
  });

  it("a 4xx with A intact is INCONCLUSIVE, never PASS (it may be a stricter, undeclared policy; it is not proof of no side effect)", () => {
    for (const status of [400, 403, 409, 422]) {
      const r = crossCase({ status, body: { error: "name taken" }, after: [A] });
      expect(v(r)).toBe("INCONCLUSIVE CROSS_SCOPE_REJECTED");
      expect(r.reasons[0]).toMatch(/\(the first record is intact in the declared probe\)$/);
    }
    expect(crossCase({ status: 409, body: { error: "x" }, plan: null }).reasons[0]).not.toMatch(/intact/);
    expect(v(crossCase({ status: 302, body: {}, after: [A] }))).toBe("INCONCLUSIVE status 302 is neither a success nor a client-error rejection");
  });
});

/* ---------- other Stage 9b single-step oracles ---------- */

const step = (expectation: OracleInput["expectation"], o: Partial<OracleInput>): string => v(judge({
  expectation, family: "COLLISION", principal: "alice", request: { effect: "write", expect_status: [201], protected_values: [], allowed: ["alice"] },
  observation: obs(201, {}), state_before: "s0", state_after: "s0", baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true, ...o,
}));

describe("Stage 9b idempotency and MUST_REJECT rules", () => {
  it("IDEMPOTENT_REPEAT: a changed state FAILs, a different answer FAILs, an unknown state is INCONCLUSIVE", () => {
    const first = (s: number): Partial<OracleInput> => ({ all_steps: [obs(s, {}), obs(201, {})] });
    expect(step("IDEMPOTENT_REPEAT", first(201))).toBe("PASS the repeat answered 201 like the first request; declared state unchanged");
    expect(step("IDEMPOTENT_REPEAT", { ...first(201), state_after: "s1" })).toBe("FAIL DUPLICATE_EFFECT");
    expect(step("IDEMPOTENT_REPEAT", first(200))).toBe("FAIL IDEMPOTENT_ANSWER_DIFFERS");
    expect(step("IDEMPOTENT_REPEAT", { ...first(201), state_after: null })).toMatch(/^INCONCLUSIVE no declared state probe/);
    expect(step("IDEMPOTENT_REPEAT", { ...first(201), prior_steps_ok: false })).toBe("INCONCLUSIVE PRIOR_STEP_FAILED");
    expect(step("IDEMPOTENT_REPEAT", { ...first(201), observation: obs(503, {}) })).toBe("FAIL SERVER_ERROR");
  });

  it("PAYLOAD_NOT_APPLIED: any state change after a different payload under the same key FAILs, whatever the status", () => {
    expect(step("PAYLOAD_NOT_APPLIED", {})).toMatch(/^PASS status 201; declared state after the different payload equals/);
    expect(step("PAYLOAD_NOT_APPLIED", { state_after: "s1" })).toBe("FAIL PAYLOAD_APPLIED_UNDER_SAME_KEY");
    expect(step("PAYLOAD_NOT_APPLIED", { state_after: "s1", observation: obs(409, {}) })).toBe("FAIL PAYLOAD_APPLIED_UNDER_SAME_KEY");
    expect(step("PAYLOAD_NOT_APPLIED", { state_before: null })).toMatch(/^INCONCLUSIVE no declared state probe/);
  });

  it("MUST_REJECT with prior_required, fail_code and the identity / control acceptance rules", () => {
    const mr = (o: Partial<OracleInput>): string => step("MUST_REJECT", { family: "WORKFLOW", prior_required: true, ...o });
    expect(mr({ prior_steps_ok: false, observation: obs(201, {}), state_after: "s1" })).toBe("INCONCLUSIVE PRIOR_STEP_FAILED");
    expect(mr({ fail_code: "DUPLICATE_UNIQUE_ACCEPTED" })).toBe("FAIL DUPLICATE_UNIQUE_ACCEPTED");
    expect(mr({ observation: obs(409, {}) })).toBe("PASS rejected with 409; declared state unchanged");
    expect(mr({ observation: obs(409, {}), state_after: "s1" })).toBe("FAIL SIDE_EFFECT_ON_REJECT");
    expect(mr({ observation: obs(409, {}), state_after: null })).toMatch(/^INCONCLUSIVE rejected with 409, but no declared state probe/);
    // identity: a 2xx alone is not proof; a state change is
    expect(mr({ accept_rule: "identity", fail_code: "WORKFLOW_HIJACK_EFFECT" })).toBe("INCONCLUSIVE status 201 for principal 'alice'"); // reason continues ": a 2xx alone is not proof"
    expect(mr({ accept_rule: "identity", fail_code: "WORKFLOW_HIJACK_EFFECT", state_after: "s1" })).toBe("FAIL WORKFLOW_HIJACK_EFFECT");
    // control: the acceptance is attributed to the credential only when the control without it was rejected
    const ctl = (s: number | null): Partial<OracleInput> => ({ accept_rule: "control", fail_code: "CSRF_ACCEPTED", control: s === null ? null : obs(s, {}) });
    expect(mr(ctl(401))).toBe("FAIL CSRF_ACCEPTED");
    expect(mr(ctl(200))).toBe("INCONCLUSIVE CREDENTIAL_NOT_SHOWN_RESPONSIBLE");
    expect(mr(ctl(null))).toBe("INCONCLUSIVE CREDENTIAL_NOT_SHOWN_RESPONSIBLE");
    expect(mr({ accept_rule: "control", fail_code: "CSRF_ACCEPTED" })).toBe("INCONCLUSIVE CREDENTIAL_NOT_SHOWN_RESPONSIBLE");
  });
});

/* ---------- the RACE oracle ---------- */

const member = (status: number | null, sync: "last_byte" | "barrier" | null = "last_byte"): RaceRun["members"][number] =>
  ({ status, error: status === null ? "TIMEOUT" : null, target_exited: false, sync });
const run = (statuses: (number | null)[], state: string | null, invariant_violations: string[] = [], o: Partial<RaceRun> = {}): RaceRun =>
  ({ started: true, setup_ok: true, members: statuses.map((s) => member(s)), state, invariant_violations, ...o });

describe("Stage 9b RACE oracle and serial orders", () => {
  const serial = [run([200, 409], "S1")];
  const ok = { baseline_ok: true, serial, serial_repeat: run([200, 409], "S1"), at_most_one_success: false };

  it("serialOrders: every distinct order of the multiset; null above the cap", () => {
    expect(serialOrders([1])).toEqual([[0]]);
    expect(serialOrders([10])).toEqual([[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]]);
    expect(serialOrders([1, 1])).toEqual([[0, 1], [1, 0]]);
    expect(serialOrders([2, 1])).toEqual([[0, 1, 2], [0, 2, 1], [2, 0, 1]]);
    expect(serialOrders([1, 1, 1])).toHaveLength(6);
    expect(serialOrders([2, 2])).toHaveLength(6);
    expect(serialOrders([1, 1, 1, 1])).toHaveLength(24);
    expect(serialOrders([1, 1, 1, 1, 1])).toBeNull();
  });

  it("PASS only with every round equal to a serial order's state; evidence keeps statuses and sync modes", () => {
    const r = judgeRace({ ...ok, rounds: [run([200, 409], "S1"), run([409, 200], "S1")] });
    expect(r.verdict).toBe("PASS");
    expect(r.reasons[0]).toMatch(/^no violation in 2 round\(s\) of 2 parallel requests \(synchronization: 4 last_byte, 0 barrier member releases\)/);
    expect(r.evidence.race!.rounds[1]).toMatchObject({ statuses: [200, 409], sync: ["last_byte", "last_byte"], successes: 1, state_sha256: "S1" });
    const mixed = judgeRace({ ...ok, rounds: [{ ...run([200, 409], "S1"), members: [member(200, "barrier"), member(409, "last_byte")] }] });
    expect(mixed.reasons[0]).toMatch(/1 last_byte, 1 barrier/);
  });

  it("sorts round statuses and sync modes deterministically regardless of member arrival order", () => {
    const perm1 = judgeRace({ ...ok, rounds: [{ ...run([200, 409, 409], "S1"), members: [member(200, "barrier"), member(409, "last_byte"), member(409, "barrier")] }] });
    const perm2 = judgeRace({ ...ok, rounds: [{ ...run([409, 200, 409], "S1"), members: [member(409, "last_byte"), member(200, "barrier"), member(409, "barrier")] }] });
    const perm3 = judgeRace({ ...ok, rounds: [{ ...run([409, 409, 200], "S1"), members: [member(409, "barrier"), member(409, "last_byte"), member(200, "barrier")] }] });
    expect(perm1.evidence.race!.rounds[0].statuses).toEqual([200, 409, 409]);
    expect(perm2.evidence.race!.rounds[0].statuses).toEqual([200, 409, 409]);
    expect(perm3.evidence.race!.rounds[0].statuses).toEqual([200, 409, 409]);
    expect(perm1.evidence.race!.rounds[0].sync).toEqual(["barrier", "barrier", "last_byte"]);
    expect(perm2.evidence.race!.rounds[0].sync).toEqual(["barrier", "barrier", "last_byte"]);
    expect(perm3.evidence.race!.rounds[0].sync).toEqual(["barrier", "barrier", "last_byte"]);

    // Shuffled permutations including null and equal statuses with different sync
    const m = [
      member(null, "last_byte"),
      member(null, "barrier"),
      member(200, "barrier"),
      member(200, "last_byte"),
      member(409, "last_byte"),
      member(409, "barrier"),
    ];
    const shuf1 = judgeRace({ ...ok, rounds: [{ ...run([200], "S1"), members: [m[0], m[1], m[2], m[3], m[4], m[5]] }] });
    const shuf2 = judgeRace({ ...ok, rounds: [{ ...run([200], "S1"), members: [m[5], m[3], m[0], m[4], m[2], m[1]] }] });
    const shuf3 = judgeRace({ ...ok, rounds: [{ ...run([200], "S1"), members: [m[2], m[4], m[1], m[5], m[0], m[3]] }] });
    const expectedStatuses = [200, 200, 409, 409, null, null];
    const expectedSync = ["barrier", "last_byte", "barrier", "last_byte", "barrier", "last_byte"];

    expect(shuf1.evidence.race!.rounds[0].statuses).toEqual(expectedStatuses);
    expect(shuf2.evidence.race!.rounds[0].statuses).toEqual(expectedStatuses);
    expect(shuf3.evidence.race!.rounds[0].statuses).toEqual(expectedStatuses);
    expect(shuf1.evidence.race!.rounds[0].sync).toEqual(expectedSync);
    expect(shuf2.evidence.race!.rounds[0].sync).toEqual(expectedSync);
    expect(shuf3.evidence.race!.rounds[0].sync).toEqual(expectedSync);
  });

  it("FAIL: invariant violated, more than one success where at most one may succeed, a state no serial order produces, 5xx, crash", () => {
    expect(v(judgeRace({ ...ok, rounds: [run([200, 200], "S2", ["/alice = -20 < 0"])] }))).toBe("FAIL INVARIANT_VIOLATED");
    expect(v(judgeRace({ ...ok, at_most_one_success: true, rounds: [run([200, 200], "S1")] }))).toBe("FAIL DUPLICATE_ACCEPTED");
    expect(v(judgeRace({ ...ok, rounds: [run([200, 409], "S1"), run([200, 200], "S2")] }))).toBe("FAIL RACE_NOT_SERIALIZABLE");
    expect(v(judgeRace({ ...ok, rounds: [run([200, 500], "S1")] }))).toBe("FAIL SERVER_ERROR");
    expect(v(judgeRace({ ...ok, rounds: [{ ...run([200, 409], "S1"), members: [member(200), { ...member(null), target_exited: true }] }] }))).toBe("FAIL SERVER_CRASH");
  });

  it("INCONCLUSIVE or NOT_PERFORMED when the reference or the round cannot be established", () => {
    expect(v(judgeRace({ ...ok, baseline_ok: false, rounds: [run([200, 200], "S2")] }))).toBe("INCONCLUSIVE the declared baseline did not succeed, so a race on this request proves nothing (baseline must pass first)");
    expect(v(judgeRace({ ...ok, rounds: [run([200, 409], "S1", [], { setup_ok: false })] }))).toBe("INCONCLUSIVE PRIOR_STEP_FAILED");
    expect(v(judgeRace({ ...ok, rounds: [run([200, null], "S1")] }))).toBe("INCONCLUSIVE NO_RESPONSE");
    expect(v(judgeRace({ ...ok, serial_repeat: run([200, 409], "S9"), rounds: [run([200, 409], "S1")] }))).toBe("INCONCLUSIVE STATE_NOT_DETERMINISTIC");
    expect(v(judgeRace({ ...ok, serial: [run([200, 409], null)], rounds: [run([200, 409], "S1")] }))).toBe("INCONCLUSIVE SERIAL_REFERENCE_UNAVAILABLE");
    expect(v(judgeRace({ ...ok, serial_repeat: null, rounds: [run([200, 409], "S1")] }))).toBe("INCONCLUSIVE SERIAL_REFERENCE_UNAVAILABLE");
    expect(judgeRace({ ...ok, rounds: [run([200, 409], null)] }).reasons[0]).toMatch(/did not answer 2xx after round 0/);
    expect(v(judgeRace({ ...ok, rounds: [run([200, 409], "S1", [], { started: false })] }))).toBe("NOT_PERFORMED TARGET_NOT_READY");
  });
});

/* ---------- Step 2: generation and declarations ---------- */

type Raw = Record<string, unknown>;
const ALL_PRINCIPALS = ["anon", "alice", "bob", "carol"];
const CROSS: Raw = { probe: "projects", entity: "project", match_pointer: "/name", scope_pointer: "/tenant", record_pointers: ["/owner", "/key"], coverage: "all_scopes" };
const BASE: Raw = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3457, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000 },
  principals: {
    alice: { kind: "user", tenant: "T1", subject: "alice", headers: { authorization: "Bearer tok-alice" } },
    bob: { kind: "user", tenant: "T2", subject: "bob", headers: { authorization: "Bearer tok-bob" } },
    carol: { kind: "user", tenant: "T1", subject: "carol", headers: { authorization: "Bearer tok-carol" } },
    anon: { kind: "unauthenticated", headers: {} },
  },
  requests: [
    { id: "health", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ALL_PRINCIPALS, expect_status: [200] },
    { id: "projects_state", method: "GET", path: "/state/projects", principal: "anon", effect: "read", allowed_principals: ALL_PRINCIPALS, expect_status: [200] },
    {
      id: "project_create", method: "POST", path: "/projects", principal: "alice", effect: "write", expect_status: [201], allowed_principals: ["alice", "bob", "carol"],
      body: { name: "apollo" }, protected_values: ["key-alice-apollo"],
      fields: [{ pointer: "/name", type: "string", unique: "tenant", cross_scope: CROSS }],
    },
  ],
  state_probes: [{ id: "projects", request: "projects_state", entities: { project: { items: "/items" } } }],
};
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const withCfg = (patch: (c: Raw) => void): Raw => { const c = clone(BASE); patch(c); return c; };
const reqOf = (c: Raw, id: string): Raw => (c.requests as Raw[]).find((r) => r.id === id)!;
const fieldOf = (c: Raw): Raw => ((reqOf(c, "project_create").fields as Raw[])[0]!);
const compile = (raw: unknown): AdversaryConfig => {
  const l = compileAdversaryConfig(raw, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};
const problems = (raw: unknown): string => compileAdversaryConfig(raw, "p", null).problems.join(" | ");
const gen = (raw: unknown = BASE) => generateCases(compile(raw), { families: ["COLLISION", "RACE"] });
const cross = (cs: readonly PlannedCase[]): PlannedCase[] => cs.filter((c) => c.expectation === "CROSS_SCOPE_DISTINCT");

describe("Stage 9b declarations: cross_scope and unique fields are validated, never guessed", () => {
  it("the declaration compiles; cross_scope references must resolve", () => {
    expect(problems(BASE)).toBe("");
    expect(problems(withCfg((c) => { fieldOf(c).cross_scope = { ...CROSS, probe: "nope" }; }))).toMatch(/field '\/name' cross_scope names unknown state probe 'nope'/);
    expect(problems(withCfg((c) => { fieldOf(c).cross_scope = { ...CROSS, entity: "nope" }; }))).toMatch(/cross_scope: state probe 'projects' declares no entity 'nope'/);
  });

  it("all_scopes requires scope_pointer; first_scope does not", () => {
    expect(problems(withCfg((c) => { const x = { ...CROSS }; delete x.scope_pointer; fieldOf(c).cross_scope = x; })))
      .toMatch(/cross_scope coverage 'all_scopes' needs scope_pointer/);
    expect(problems(withCfg((c) => { const x: Raw = { ...CROSS, coverage: "first_scope" }; delete x.scope_pointer; fieldOf(c).cross_scope = x; }))).toBe("");
  });

  it("malformed declarations are INVALID with a reason, never repaired", () => {
    const bad: [string, (c: Raw) => void, RegExp][] = [
      ["cross_scope without a tenant/owner unique", (c) => { fieldOf(c).unique = "global"; }, /declares cross_scope without unique 'tenant' or 'owner'/],
      ["cross_scope without unique at all", (c) => { delete fieldOf(c).unique; }, /declares cross_scope without unique 'tenant' or 'owner'/],
      ["unique on a read request", (c) => { reqOf(c, "projects_state").fields = [{ pointer: "/q", in: "query", type: "string", unique: "tenant" }]; }, /unique field '\/q' on a request without effect 'write'/],
      ["unknown coverage word", (c) => { fieldOf(c).cross_scope = { ...CROSS, coverage: "some_scopes" }; }, /coverage/],
      ["no record pointers", (c) => { fieldOf(c).cross_scope = { ...CROSS, record_pointers: [] }; }, /record_pointers/],
      ["a match pointer that is not a JSON pointer", (c) => { fieldOf(c).cross_scope = { ...CROSS, match_pointer: "name" }; }, /match_pointer/],
      ["an undeclared member", (c) => { fieldOf(c).cross_scope = { ...CROSS, infer: true }; }, /infer/],
      ["unknown unique scope", (c) => { fieldOf(c).unique = "region"; }, /unique/],
      ["idempotency_key on a read request", (c) => { reqOf(c, "projects_state").idempotency_key = { in: "header", name: "idem" }; }, /idempotency_key on a request without effect 'write'/],
    ];
    for (const [what, patch, re] of bad) {
      const l = compileAdversaryConfig(withCfg(patch), "p", null);
      expect(l.status, what).toBe("INVALID");
      expect(l.config, what).toBeNull();
      expect(l.problems.join(" | "), what).toMatch(re);
    }
  });
});

describe("Stage 9b COLLISION generation: cross-scope cases come only from declared tenant/owner-unique fields", () => {
  it("tenant-unique: one cross case per allowed principal of another tenant, with the declared plan and protected values", () => {
    const g = gen();
    const xs = cross(g.cases);
    expect(xs.map((c) => c.case_id)).toEqual(["COLLISION:project_create:unique:cross:bob:body/name"]); // carol shares alice's tenant; anon is not allowed
    const c = xs[0]!;
    expect(c).toMatchObject({ family: "COLLISION", test_class: "IDEMPOTENCY", principal: "bob", judged: 1, prior_required: true, extra_protected: ["key-alice-apollo"] });
    expect(c.steps.map((s) => s.principal)).toEqual(["alice", "bob"]);
    expect(c.steps[1]!.body).toBe(c.steps[0]!.body);
    expect(c.cross_scope).toEqual({ probe: "projects", items: "/items", match_pointer: "/name", scope_pointer: "/tenant", record_pointers: ["/owner", "/key"], coverage: "all_scopes", value: "apollo", first_scope: "T1", other_scope: "T2" });
  });

  it("owner-unique: every allowed principal with another subject; the scope values are subjects", () => {
    const xs = cross(gen(withCfg((c) => { fieldOf(c).unique = "owner"; fieldOf(c).cross_scope = { ...CROSS, scope_pointer: "/owner", record_pointers: ["/key"] }; })).cases);
    expect(xs.map((c) => c.case_id)).toEqual(["COLLISION:project_create:unique:cross:bob:body/name", "COLLISION:project_create:unique:cross:carol:body/name"]);
    expect(xs.map((c) => [c.cross_scope!.first_scope, c.cross_scope!.other_scope])).toEqual([["alice", "bob"], ["alice", "carol"]]);
  });

  it("global-unique and undeclared fields get no cross case; a duplicate and a concurrent case per unique field", () => {
    const glob = gen(withCfg((c) => { fieldOf(c).unique = "global"; delete fieldOf(c).cross_scope; }));
    expect(cross(glob.cases)).toEqual([]);
    expect(glob.cases.map((c) => c.case_id)).toEqual(expect.arrayContaining(["COLLISION:project_create:unique:dup:body/name", "RACE:project_create:unique:concurrent:body/name"]));
    const none = gen(withCfg((c) => { delete fieldOf(c).unique; delete fieldOf(c).cross_scope; }));
    expect(none.cases.filter((c) => c.family === "COLLISION" || c.family === "RACE")).toEqual([]);
    const dup = glob.cases.find((c) => c.case_id === "COLLISION:project_create:unique:dup:body/name")!;
    expect(dup).toMatchObject({ expectation: "MUST_REJECT", fail_code: "DUPLICATE_UNIQUE_ACCEPTED", prior_required: true, judged: 1 });
    const race = glob.cases.find((c) => c.case_id === "RACE:project_create:unique:concurrent:body/name")!;
    expect(race).toMatchObject({ test_class: "CONCURRENCY", expectation: "SERIALIZABLE" });
    expect(race.race).toMatchObject({ at_most_one_success: true, probe_ids: ["projects"] });
  });

  it("Z3: a tenant-unique field without cross_scope still gets the cross case, with no plan (judged INCONCLUSIVE unless exposure or 5xx)", () => {
    const xs = cross(gen(withCfg((c) => { delete fieldOf(c).cross_scope; })).cases);
    expect(xs.map((c) => c.case_id)).toEqual(["COLLISION:project_create:unique:cross:bob:body/name"]);
    expect(xs[0]!.cross_scope).toBeUndefined();
    expect(xs[0]!.extra_protected).toEqual(["key-alice-apollo"]);
  });

  it("the declared coverage is carried as declared: CDAS never upgrades first_scope to all_scopes", () => {
    const first = cross(gen(withCfg((c) => { fieldOf(c).cross_scope = { ...CROSS, coverage: "first_scope" }; })).cases);
    expect(first[0]!.cross_scope).toMatchObject({ coverage: "first_scope", scope_pointer: "/tenant" });
    const noScope = cross(gen(withCfg((c) => { const x: Raw = { ...CROSS, coverage: "first_scope" }; delete x.scope_pointer; fieldOf(c).cross_scope = x; })).cases);
    expect(noScope[0]!.cross_scope!.coverage).toBe("first_scope");
    expect(noScope[0]!.cross_scope!.scope_pointer).toBeUndefined();
  });

  it("no allowed principal in another scope, or undeclared scope attributes: a skip record with the reason, no cross case", () => {
    const solo = gen(withCfg((c) => { reqOf(c, "project_create").allowed_principals = ["alice", "carol"]; }));
    expect(cross(solo.cases)).toEqual([]);
    expect(solo.skipped).toContainEqual({ request_id: "project_create", pointer: "/name", family: "COLLISION",
      reason: "NOT_PERFORMED: unique:cross for body/name needs an allowed principal whose declared tenant differs from 'alice''s (both declared)" });
    const noTenant = gen(withCfg((c) => { delete ((c.principals as Raw).bob as Raw).tenant; }));
    expect(cross(noTenant.cases)).toEqual([]);
  });

  it("a request with an idempotency key: unique fields are skipped with the reason (an identical repeat is an idempotent replay)", () => {
    const g = gen(withCfg((c) => {
      const r = reqOf(c, "project_create");
      r.headers = { "idempotency-key": "k-1" };
      r.idempotency_key = { in: "header", name: "idempotency-key" };
    }));
    expect(cross(g.cases)).toEqual([]);
    expect(g.cases.filter((c) => c.family !== "BASELINE").map((c) => c.case_id)).toEqual(["COLLISION:project_create:idem:same", "RACE:project_create:idem:parallel"]);
    expect(g.skipped.map((s) => s.reason)).toEqual(expect.arrayContaining([
      "NOT_PERFORMED: idem:different_payload needs idempotency_key.different_payload (CDAS never invents a payload)",
      expect.stringMatching(/^NOT_PERFORMED: unique body\/name: the request declares an idempotency key/),
    ]));
  });

  it("generation is deterministic and no Stage 9b case is a SECURITY case (SECURITY stays ORACLE_ONLY)", () => {
    const a = generateCases(compile(BASE)), b = generateCases(compile(BASE));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(a.cases.filter((c) => c.test_class === "SECURITY")).toEqual([]);
    expect(STRATEGIES.find((s) => s.id === "ADV-COLLISION")!.oracle).toMatch(/PASS only with a declared all_scopes probe showing the first record intact/);
  });
});

describe("Stage 9b WORKFLOW, SEQUENCE and HIJACK generation from the fixture declarations", () => {
  it("SEQUENCE with declared captures: in_order carries the captured id; without_first keeps the declared value (the capture does not exist yet)", () => {
    const g = generateCases(compile(WORKFLOW_CONFIG), { families: ["SEQUENCE", "WORKFLOW"] });
    const byKey = (id: string): PlannedCase => g.cases.find((c) => c.case_id === id)!;
    const inOrder = byKey("SEQUENCE:checkout:in_order");
    expect(inOrder.steps[0]!.captures).toEqual([{ name: "order", pointer: "/id" }]);
    expect(inOrder.steps[1]!.target).toBe(`/orders/${captureMark("order")}/pay`);
    expect(byKey("SEQUENCE:checkout:without_first").steps.map((s) => s.target)).toEqual(["/orders/o-none/pay"]);
    expect(byKey("WORKFLOW:checkout:skip:0").steps.map((s) => s.target)).toEqual(["/orders/o-none/pay"]);
    expect(byKey("WORKFLOW:checkout:tamper:1:order:0").steps[1]!.target).toBe("/orders/o-bob/pay");
    expect(byKey("WORKFLOW:checkout:tamper:1:order:0").extra_protected).toEqual(["bob-secret-order"]);
    expect(g.cases.filter((c) => c.family === "WORKFLOW").map((c) => c.case_id).sort()).toEqual([
      "WORKFLOW:checkout:as:anon@1", "WORKFLOW:checkout:as:bob@1", "WORKFLOW:checkout:as:carol@1", "WORKFLOW:checkout:replay:1",
      "WORKFLOW:checkout:skip:0", "WORKFLOW:checkout:tamper:1:order:0"]);
  });

  it("HIJACK and CSRF: binding needs the other principal's declared binding header; CSRF cases come from the declaration; fixation has a control", () => {
    const g = generateCases(compile(SESSION_CONFIG), { families: ["HIJACK", "REUSE"] });
    const ids = g.cases.filter((c) => c.family !== "BASELINE").map((c) => c.case_id).sort();
    expect(ids).toEqual([
      "HIJACK:csrf_token:binding:bob", "HIJACK:fixation:session_fixation", "HIJACK:me:binding:bob", "HIJACK:note_create:binding:bob",
      "HIJACK:note_create:csrf:binding:bob", "HIJACK:note_create:csrf:empty", "HIJACK:note_create:csrf:foreign_origin", "HIJACK:note_create:csrf:foreign_token",
      "HIJACK:note_create:csrf:removed", "REUSE:note_create:csrf:after:csrf_token", "REUSE:note_create:csrf:second_use"]);
    expect(g.skipped.some((s) => s.reason.includes("binding:anon: principal 'anon' declares no x-device header"))).toBe(true);
    const fix = g.cases.find((c) => c.case_id === "HIJACK:fixation:session_fixation")!;
    expect(fix.steps.map((s) => s.request_id)).toEqual(["session_start", "login", "me", "me"]);
    expect([fix.judged, fix.control_step, fix.accept_rule]).toEqual([2, 3, "control"]);
    expect(fix.steps[3]!.headers.cookie).toBeUndefined();
    // the plain note_create baseline carries no CSRF token (a correct server rejects it); the token cases are gated by the #csrf baseline
    expect(g.cases.find((c) => c.case_id === "BASELINE:note_create:baseline")!.steps[0]!.headers["x-csrf"]).toBeUndefined();
    expect(g.cases.find((c) => c.case_id === "HIJACK:note_create:csrf:removed")!.depends_on_baseline).toEqual(["note_create#csrf"]);
    expect(g.cases.find((c) => c.case_id === "HIJACK:note_create:binding:bob")!.depends_on_baseline).toEqual(["note_create"]);
  });

  it("review fix: csrf:binding:<p> is gated on <p>'s token working in <p>'s own session (a positive control), not only on the tested principal's", () => {
    const g = generateCases(compile(SESSION_CONFIG), { families: ["HIJACK"] });
    const bind = g.cases.find((c) => c.case_id === "HIJACK:note_create:csrf:binding:bob")!;
    expect(bind.depends_on_baseline).toEqual(["note_create#csrf", "note_create#csrf@bob"]);
    // the cross-session case: bob's token, alice's session
    expect(bind.steps.map((s) => [s.request_id, s.principal])).toEqual([["csrf_token", "bob"], ["note_create", "alice"], ["note_create", "alice"]]);
    // the positive control: bob obtains a token and uses it on the SAME request in bob's own session; the same capture feeds the token
    const own = g.cases.find((c) => c.case_id === "BASELINE:note_create#csrf@bob:baseline")!;
    expect([own.family, own.expectation, own.principal, own.judged]).toEqual(["BASELINE", "SUCCEED", "bob", 1]);
    expect(own.steps.map((s) => [s.request_id, s.principal])).toEqual([["csrf_token", "bob"], ["note_create", "bob"]]);
    expect(own.steps[0]!.captures).toEqual(bind.steps[0]!.captures);
    expect(own.steps[1]!.headers["x-csrf"]).toBe(bind.steps[1]!.headers["x-csrf"]);
    expect(own.steps[1]!.headers["x-csrf"]).toBe(captureMark(own.steps[0]!.captures![0]!.name));
    // run gating: the binding case is judged only when every listed baseline PASSed; a failed own-session baseline makes it INCONCLUSIVE
    const mr = (baseline_ok: boolean): string => step("MUST_REJECT", { family: "HIJACK", baseline_ok, prior_required: true, accept_rule: "control", fail_code: "CSRF_TOKEN_NOT_BOUND", control: obs(401, {}), observation: obs(403, {}) });
    expect(mr(true)).toMatch(/^PASS/);
    expect(mr(false)).toMatch(/^INCONCLUSIVE/);
    // a principal not allowed on the request gets no binding case (its token could not be shown to work in its own session)
    const noBob = { ...SESSION_CONFIG, requests: SESSION_CONFIG.requests.map((r) => r.id === "note_create" ? { ...r, allowed_principals: ["alice"] } : r) };
    const g2 = generateCases(compile(noBob), { families: ["HIJACK"] });
    expect(g2.cases.some((c) => c.case_id === "HIJACK:note_create:csrf:binding:bob")).toBe(false);
    expect(g2.skipped.some((s) => s.reason.includes("csrf:binding:bob: 'bob' is not allowed on 'note_create'"))).toBe(true);
  });

  it("REUSE artifacts: baseline, second use, revocation, another allowed principal, expiry; a non-allowed principal and a missing operation are skip records", () => {
    const g = generateCases(compile(WORKFLOW_CONFIG), { families: ["REUSE"] });
    expect(g.cases.filter((c) => c.request_id === "email_code").map((c) => c.case_id).sort()).toEqual([
      "BASELINE:email_code:baseline", "REUSE:email_code:after:code_revoke", "REUSE:email_code:expired", "REUSE:email_code:principal:bob", "REUSE:email_code:second_use"]);
    const exp = g.cases.find((c) => c.case_id === "REUSE:email_code:expired")!;
    expect(exp.env).toEqual({ CODE_TTL_MS: "300" });
    expect(exp.steps[1]!.delay_ms).toBe(600);
    const why = g.skipped.filter((s) => s.request_id === "email_code").map((s) => s.reason);
    expect(why.some((r) => r.includes("principal:carol is not generated"))).toBe(true);
    expect(why.some((r) => r.includes("operation:<artifact> needs another declared artifact"))).toBe(true);
  });

  it("review fix: operation:<b> is gated on the target artifact's own issue/use baseline as well as the tested artifact's", () => {
    // a second declared artifact (issued by code_issue, used by code_use), so each artifact's value can be presented to the other's operation
    const two = { ...WORKFLOW_CONFIG, artifacts: [...WORKFLOW_CONFIG.artifacts, {
      id: "reset_code", issued_by: "code_issue", pointer: "/code", used_by: [{ request: "code_use", at: { in: "body", name: "code" } }], single_use: true, revoked_by: [] }] };
    const g = generateCases(compile(two), { families: ["REUSE"] });
    const op = g.cases.find((c) => c.case_id === "REUSE:email_code:operation:reset_code")!;
    expect(op.depends_on_baseline).toEqual(["email_code", "reset_code"]);
    const back = g.cases.find((c) => c.case_id === "REUSE:reset_code:operation:email_code")!;
    expect(back.depends_on_baseline).toEqual(["reset_code", "email_code"]);
    // the target's baseline is generated (its own declared issue then use) ...
    const tb = g.cases.find((c) => c.case_id === "BASELINE:reset_code:baseline")!;
    expect(tb.steps.map((s) => s.request_id)).toEqual(["code_issue", "code_use"]);
    expect(JSON.parse(tb.steps[1]!.body!)).toEqual({ code: captureMark(tb.steps[0]!.captures![0]!.name) });
    // ... even when the selection names only the tested artifact's requests, so the prerequisite is never silently absent
    const sel = { ...two, artifacts: [two.artifacts[0]!, { ...two.artifacts[1]!, issued_by: "order_create", pointer: "/id", used_by: [{ request: "order_pay", at: { in: "path", name: "id" } }] }] };
    const gs = generateCases(compile(sel), { families: ["REUSE"], request_ids: ["code_issue", "code_use"] });
    expect(gs.cases.find((c) => c.case_id === "REUSE:email_code:operation:reset_code")!.depends_on_baseline).toEqual(["email_code", "reset_code"]);
    expect(gs.cases.some((c) => c.case_id === "BASELINE:reset_code:baseline")).toBe(true);
    // run gating: a failed target baseline makes the case INCONCLUSIVE, never PASS
    const mr = (baseline_ok: boolean): string => step("MUST_REJECT", { family: "REUSE", baseline_ok, prior_required: true, fail_code: "ARTIFACT_WRONG_OPERATION_ACCEPTED", observation: obs(400, {}) });
    expect(mr(true)).toMatch(/^PASS/);
    expect(mr(false)).toMatch(/^INCONCLUSIVE/);
  });
});
