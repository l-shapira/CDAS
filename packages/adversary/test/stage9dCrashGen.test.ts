import { describe, expect, it } from "vitest";
import {
  attachCrashEvidence, classifyCrash, compileAdversaryConfig, CRASH_DEFERRED, CRASH_REPEAT_LIMIT, generateCases, judge, pollutionSentinel, STRATEGIES,
  type CrashCaseObservation, type OracleInput, type StepObservation,
} from "../src/index.js";
import { CRASH_CONFIG } from "./crashFixture.js";

/** Stage 9d step 4: CRASH generation (opt-in), the CRASH oracle checks, and classifier / verdict separation (R4). No Docker. */

const cfg = (() => { const l = compileAdversaryConfig(CRASH_CONFIG, ".cdas/adversary.json", null); if (l.config === null) throw new Error(l.problems.join("; ")); return l.config; })();
const crash = () => generateCases(cfg, { families: ["CRASH"] });

describe("CRASH generation", () => {
  it("is opt-in: an unrestricted run generates no CRASH case and no CRASH record", () => {
    const all = generateCases(cfg);
    expect(all.cases.filter((c) => c.family === "CRASH")).toEqual([]);
    expect(all.skipped.filter((s) => s.family === "CRASH")).toEqual([]);
    expect(generateCases(cfg, { families: ["BUFFER"] }).cases.some((c) => c.family === "CRASH")).toBe(false);
  });

  it("records the deferred high-load generators explicitly and never generates them", () => {
    const g = crash();
    expect(g.skipped).toContainEqual({ request_id: "crash", pointer: null, family: "CRASH", reason: CRASH_DEFERRED });
    expect(g.cases.every((c) => ["ADV-BASELINE", "ADV-CRASH-PROTO", "ADV-CRASH-NUMERIC"].includes(c.strategy_id))).toBe(true);
    expect(g.skipped.filter((s) => s.family === "CRASH" && s.request_id !== "crash").map((s) => s.request_id).sort()).toEqual(["health", "view"]);
  });

  it("prototype-pollution cases: reference, follow-ups, judged prototype member, the same follow-ups; per-case sentinel", () => {
    const c = crash().cases.find((x) => x.case_id === "CRASH:merge:crash:proto:__proto__")!;
    const s = pollutionSentinel("merge:crash:proto:__proto__");
    // follow-ups: the unmodified request and the declared state probe /view
    expect(c.steps.map((w) => `${w.method} ${w.target}`)).toEqual(["POST /merge", "POST /merge", "GET /view", "POST /merge", "POST /merge", "GET /view"]);
    expect(c.judged).toBe(3);
    expect(c.pollution).toEqual({ sentinel: s.value, ref: 0, ref_follow: [1, 2], follow: [4, 5] });
    expect(JSON.parse(c.steps[0]!.body!)).toEqual({ cdas_pp_ref: { [s.key]: s.value }, name: "a", opts: { color: "red" } });
    expect(c.steps[3]!.body).toBe(`{"__proto__":{"${s.key}":"${s.value}"},"name":"a","opts":{"color":"red"}}`);
    expect(c.steps[1]!.body).toBe(JSON.stringify(CRASH_CONFIG.requests[2]!.body));
    expect(c.steps[2]!.body).toBeNull();
    // only the judged step is instrumented; the crash loop is capped
    expect(c.steps.map((w) => [w.liveness ?? false, w.probe_during ?? false, w.repeat_on_exit ?? 0])).toEqual([
      [false, false, 0], [false, false, 0], [false, false, 0], [true, true, CRASH_REPEAT_LIMIT], [false, false, 0], [false, false, 0]]);
    expect(c).toMatchObject({ expectation: "MAY_ACCEPT", test_class: "RESOURCE_LIMIT", crash_generator: "prototype_pollution", depends_on_baseline: ["merge"] });
    const k = crash().cases.find((x) => x.case_id === "CRASH:merge:crash:proto:constructor")!;
    expect(k.steps[3]!.body).toContain(`"constructor":{"prototype":{"${pollutionSentinel("merge:crash:proto:constructor").key}"`);
    expect(k.pollution!.sentinel).not.toBe(s.value);
  });

  it("out-of-range numerals: raw JSON text, declared bounds decide MUST_REJECT, integers get no underflow", () => {
    const g = crash().cases.filter((c) => c.strategy_id === "ADV-CRASH-NUMERIC");
    const row = (id: string) => g.find((c) => c.case_id === id)!;
    expect(g.map((c) => c.case_id).sort()).toEqual([
      "CRASH:price:crash:numeric:/price:digits_30", "CRASH:price:crash:numeric:/price:overflow_neg", "CRASH:price:crash:numeric:/price:overflow_pos", "CRASH:price:crash:numeric:/price:underflow",
      "CRASH:qty:crash:numeric:/qty:digits_30", "CRASH:qty:crash:numeric:/qty:overflow_neg", "CRASH:qty:crash:numeric:/qty:overflow_pos"]);
    expect(row("CRASH:qty:crash:numeric:/qty:overflow_pos")).toMatchObject({ expectation: "MUST_REJECT", fail_code: "NUMBER_OUT_OF_RANGE_ACCEPTED" });
    expect(row("CRASH:qty:crash:numeric:/qty:overflow_pos").steps[0]!.body).toBe('{"qty":1e400}');
    expect(row("CRASH:qty:crash:numeric:/qty:digits_30").steps[0]!.body).toBe('{"qty":123456789012345678901234567890}');
    expect(row("CRASH:price:crash:numeric:/price:overflow_pos")).toMatchObject({ expectation: "MAY_ACCEPT" });
    expect(row("CRASH:price:crash:numeric:/price:overflow_pos").fail_code).toBeUndefined();
    expect(row("CRASH:price:crash:numeric:/price:underflow").steps[0]!.body).toBe('{"price":1e-400}');
  });

  it("is deterministic and the strategies are registered", () => {
    expect(STRATEGIES.filter((s) => s.family === "CRASH").map((s) => s.id)).toEqual(["ADV-CRASH-PROTO", "ADV-CRASH-NUMERIC",
      // Stage 9d step 5 restart replay
      "ADV-CRASH-RESTART-REPLAY", "ADV-CRASH-DURABLE", "ADV-CRASH-AUTHZ", "ADV-CRASH-ATOMIC", "ADV-CRASH-RETRY",
      // Stage 9d step 6 corruption families
      "ADV-CORRUPT-STATE", "ADV-CORRUPT-UPLOAD", "ADV-CORRUPT-STARTUP"]);
  });
});


const ok = (body = "{}", o: Partial<StepObservation> = {}): StepObservation => ({ status: 200, body, body_bytes: body.length, truncated: false, error: null, target_exited: false, live_after: null, ...o });
const DURING = { polls: 3, answered: 3, unanswered: 0, max_ms: 5, target_exited: false };
const input = (o: Partial<OracleInput> = {}, cc: Partial<CrashCaseObservation> | null = {}): OracleInput => ({
  expectation: "MAY_ACCEPT", family: "CRASH", request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["anon"] }, principal: "anon",
  observation: ok("{}", { live_after: true }), state_before: null, state_after: null, baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true,
  ...(cc === null ? {} : { crash_case: { during: DURING, repeat: { limit: 2, attempts: 1, exits: 0, stopped: "NO_EXIT", restarts: [] }, live_ms: 4, ...cc } }), ...o,
});
const SENT = "DASPPABCDEF0123";
const pollution = (ref_follow: (StepObservation | null)[], follow: (StepObservation | null)[]): Partial<CrashCaseObservation> => ({ pollution: { sentinel: SENT, ref: ok(), ref_follow, follow } });

describe("CRASH oracle (existing semantics kept; checks only add FAIL with evidence or withhold PASS)", () => {
  it("expected behaviour: accepted or rejected, live, every poll answered: PASS", () => {
    expect(judge(input()).verdict).toBe("PASS");
    expect(judge(input({ observation: ok("{}", { status: 400, live_after: true }) })).verdict).toBe("PASS");
    expect(judge(input({}, pollution([ok(), ok()], [ok(), ok()]))).reasons.join(" ")).toMatch(/PROTOTYPE_POLLUTION not observed in 2 follow-up\(s\) \(absence is not proof\)/);
  });

  it("an unexpected exit is SERVER_CRASH; lost readiness is READINESS_LOST; 5xx is SERVER_ERROR (as BUFFER)", () => {
    expect(judge(input({ observation: ok("{}", { target_exited: true }) })).reasons[0]).toMatch(/^SERVER_CRASH/);
    expect(judge(input({ observation: { ...ok(), status: null, error: "ECONNRESET", target_exited: true } })).verdict).toBe("FAIL");
    expect(judge(input({ observation: ok("{}", { live_after: false, live_exited: true }) })).reasons[0]).toMatch(/^READINESS_LOST/);
    expect(judge(input({ observation: ok("{}", { live_after: true, live_status: 503, ready_status: 200 }) })).reasons[0]).toMatch(/^READINESS_LOST/);
    expect(judge(input({ observation: ok("{}", { live_after: false }) })).reasons[0]).toMatch(/^READINESS_UNANSWERED/);
    expect(judge(input({ observation: ok("{}", { status: 503, live_after: true }) })).reasons[0]).toMatch(/^SERVER_ERROR/);
    expect(judge(input({ observation: { ...ok(), status: null, error: "TIMEOUT", live_after: true } })).verdict).toBe("INCONCLUSIVE");
    // MUST_REJECT: an accepted out-of-range numeral fails with its code
    expect(judge(input({ expectation: "MUST_REJECT", fail_code: "NUMBER_OUT_OF_RANGE_ACCEPTED" })).reasons[0]).toMatch(/^NUMBER_OUT_OF_RANGE_ACCEPTED/);
  });

  it("the readiness rule is not extended to other families (shared semantics unchanged)", () => {
    expect(judge(input({ family: "EXPLORATORY", observation: ok("{}", { live_after: false }) }, null)).verdict).toBe("PASS");
    expect(judge(input({ family: "BUFFER", observation: ok("{}", { live_after: false, live_exited: true }) }, null)).reasons[0]).toMatch(/^READINESS_LOST/);
    expect(judge(input({ family: "BUFFER", observation: ok("{}", { live_after: false }) }, null)).reasons[0]).toMatch(/^READINESS_UNANSWERED/);
  });

  it("missing or ambiguous readiness evidence never yields PASS", () => {
    expect(judge(input({}, { during: null })).reasons[0]).toMatch(/^READINESS_DURING_NOT_REPORTED/);
    const r = judge(input({}, { during: { ...DURING, unanswered: 1 } }));
    expect([r.verdict, r.reasons[0]]).toEqual(["INCONCLUSIVE", expect.stringMatching(/^READINESS_INTERRUPTED_DURING_REQUEST: 1 of 3/)]);
    expect(judge(input({ observation: ok("{}", { live_after: null }) })).reasons[0]).toMatch(/^READINESS_RECHECK_NOT_MADE/);
    // a FAIL is never softened by these checks
    expect(judge(input({ observation: ok("{}", { live_after: false, live_exited: true }) }, { during: null })).verdict).toBe("FAIL");
  });

  it("prototype pollution: leaked, effect, not attributable, reference failed, incomplete", () => {
    const leak = judge(input({}, pollution([ok(), ok('{"view":{}}')], [ok(), ok(`{"view":{"cdas_pp_x":"${SENT}"}}`)])));
    expect([leak.verdict, leak.reasons[0]]).toEqual(["FAIL", expect.stringMatching(/^PROTOTYPE_POLLUTION_LEAKED/)]);
    expect(leak.evidence.crash_case!.pollution).toMatchObject({ in_follow: true, in_ref_follow: false, stored_copy: false, follow_statuses: [200, 200] });
    // the sentinel also after the ordinary-member reference: stored data, not attributable
    expect(judge(input({}, pollution([ok(SENT), ok()], [ok(SENT), ok()]))).reasons[0]).toMatch(/^POLLUTION_NOT_ATTRIBUTABLE/);
    // a stored copy of the prototype member itself
    expect(judge(input({}, pollution([ok(), ok()], [ok(`{"__proto__":{"k":"${SENT}"}}`), ok()]))).reasons[0]).toMatch(/^POLLUTION_NOT_ATTRIBUTABLE/);
    // a follow-up breaks after the judged step but not after the reference
    const eff = judge(input({}, pollution([ok(), ok()], [ok(), { ...ok(), status: null, error: "ECONNRESET", target_exited: true }])));
    expect([eff.verdict, eff.reasons[0]]).toEqual(["FAIL", expect.stringMatching(/^PROTOTYPE_POLLUTION_EFFECT: follow-up 2 ended with a target exit/)]);
    expect(judge(input({}, pollution([ok(), ok("{}", { status: 500 })], [ok(), ok("{}", { status: 500 })]))).reasons[0]).toMatch(/^REFERENCE_FOLLOW_UP_FAILED/);
    expect(judge(input({}, pollution([ok(), ok()], [ok(), null]))).reasons[0]).toMatch(/^POLLUTION_CHECK_INCOMPLETE/);
    expect(judge(input({}, pollution([ok(), { ...ok(), status: null, error: "TIMEOUT" }], [ok(), ok()]))).verdict).toBe("INCONCLUSIVE");
  });

  it("the crash loop is evidence only: the verdict is the same with or without it", () => {
    const fail = input({ observation: ok("{}", { target_exited: true }) });
    const a = judge(fail);
    const b = judge({ ...fail, crash_case: { ...fail.crash_case!, repeat: { limit: 2, attempts: 3, exits: 3, stopped: "LIMIT", restarts: [{ ready: true, ready_ms: 50 }, { ready: true, ready_ms: 50 }] } } });
    expect(b.verdict).toBe(a.verdict);
    expect(b.reasons).toContain("CRASH_LOOP_EVIDENCE: 3 of 3 send(s) of the same input ended with a target exit (limit 2 re-send(s), stopped: LIMIT)");
  });
});

describe("classifier / verdict separation (R4)", () => {
  const exit = { observed_at: "c0.s0", phase: "after_step" as const, exit_code: 1, signal: null, killed_by_cdas: false, uptime_ms: 9, stderr_tail: "RangeError: Invalid array length\n    at Server.<anonymous> (/work/server.js:3:4)\n", stderr_bytes: 80, stderr_markers: [], oom_kill_delta: 0, oom_source: "cgroup" };
  const real = classifyCrash({ exit, generator: "numeric", request: { error: "ECONNRESET", status: null }, liveness: { checked: true, live_after: false, latency_ms: 1, request_timeout_ms: 3000 }, repeats: { attempts: 3, exits: 3 } });
  const forged = { ...real, labels: [{ id: "CRASH-003" as const, title: "Out-of-memory", strength: "CORROBORATED" as const, signals: [] }], notes: ["PASS"] };

  it("the same outcome with the classifier record attached, replaced, or absent", () => {
    for (const i of [input(), input({ observation: ok("{}", { target_exited: true }) }), input({}, { during: null }), input({}, pollution([ok(), ok()], [ok(), ok(SENT)]))]) {
      const base = judge(i);
      for (const rec of [real, forged, null]) {
        const o = attachCrashEvidence(base, rec);
        expect([o.verdict, o.reasons]).toEqual([base.verdict, base.reasons]);
        expect(o.evidence.crash).toEqual(rec === null ? undefined : rec);
      }
    }
    expect(real.labels.map((l) => l.id)).toEqual(["CRASH-001", "CRASH-002", "CRASH-008", "CRASH-011"]);
  });

  it("the oracle input carries no classifier output", () => {
    expect(Object.keys(input()).some((k) => /crash$|label|classif/.test(k))).toBe(false);
    expect(Object.keys(input().crash_case!)).toEqual(["during", "repeat", "live_ms"]);
  });
});
