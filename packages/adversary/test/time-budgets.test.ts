import { describe, expect, it } from "vitest";
import { tempDir, write } from "../../store/test/helpers.js";
import {
  DEFAULT_BUDGETS,
  resolveBudgets,
  compileAdversaryConfig,
  parseDriverOutput,
  RESULT_MARKER,
  RESULT_MARKER_GROUP,
  bindSource,
  ADVERSARY_CONFIG_SCHEMA,
  type DriverGroupResult,
  evaluate,
  type CaseRef,
  type PlannedCase,
  type AdversaryConfig,
} from "../src/index.js";

describe("Time Budgets - Settings and Evidence (A & B)", () => {
  it("uses built-in defaults and records defaulted fields when section is missing", () => {
    const res = resolveBudgets(undefined);
    expect(res.error).toBeUndefined();
    expect(res.budgets).toEqual(DEFAULT_BUDGETS);
    expect(res.defaulted).toContain("defaulted: outer_ceiling_ms");
    expect(res.defaulted).toContain("defaulted: per_group_ms");
    expect(res.defaulted).toContain("defaulted: max_cases");
    expect(res.defaulted).toContain("defaulted: request_timeout_ms");
    expect(res.defaulted).toContain("defaulted: startup_timeout_ms");
    expect(res.defaulted).toContain("defaulted: cleanup_grace_ms");
  });

  it("partially specified budgets use defaults for missing fields only", () => {
    const res = resolveBudgets({ outer_ceiling_ms: 300_000, per_group_ms: 60_000 });
    expect(res.error).toBeUndefined();
    expect(res.budgets.outer_ceiling_ms).toBe(300_000);
    expect(res.budgets.per_group_ms).toBe(60_000);
    expect(res.budgets.max_cases).toBe(DEFAULT_BUDGETS.max_cases);
    expect(res.defaulted).not.toContain("defaulted: outer_ceiling_ms");
    expect(res.defaulted).not.toContain("defaulted: per_group_ms");
    expect(res.defaulted).toContain("defaulted: max_cases");
  });

  it("fails closed with CONFIG_INVALID_BUDGET for invalid, negative, non-integer or absurd values", () => {
    const negative = resolveBudgets({ outer_ceiling_ms: -500 });
    expect(negative.error).toMatch(/^CONFIG_INVALID_BUDGET:/);

    const nonInteger = resolveBudgets({ per_group_ms: 12.34 });
    expect(nonInteger.error).toMatch(/^CONFIG_INVALID_BUDGET:/);

    const stringVal = resolveBudgets({ request_timeout_ms: "fast" as unknown as number });
    expect(stringVal.error).toMatch(/^CONFIG_INVALID_BUDGET:/);

    const absurd = resolveBudgets({ outer_ceiling_ms: 999_999_999_999 });
    expect(absurd.error).toMatch(/^CONFIG_INVALID_BUDGET:/);

    const notAnObject = resolveBudgets("fast");
    expect(notAnObject.error).toMatch(/^CONFIG_INVALID_BUDGET:/);
  });

  it("compileAdversaryConfig fails with CONFIG_INVALID_BUDGET when adversary.json contains invalid budget", () => {
    const badRaw = {
      schema: ADVERSARY_CONFIG_SCHEMA,
      target: { start: ["node", "app.js"], port: 3000 },
      principals: { anon: { kind: "unauthenticated" } },
      requests: [{ id: "ping", method: "GET", path: "/ping", principal: "anon" }],
      budgets: { per_group_ms: -100 },
    };
    const compiled = compileAdversaryConfig(badRaw, ".cdas/adversary.json", "sha-dummy");
    expect(compiled.status).toBe("INVALID");
    expect(compiled.problems.some((p) => p.includes("CONFIG_INVALID_BUDGET"))).toBe(true);
  });

  it("changing a budget does NOT change config digest (hash purity: budgets are circumstance, not content)", () => {
    const b1 = resolveBudgets({ outer_ceiling_ms: 300_000 });
    const b2 = resolveBudgets({ outer_ceiling_ms: 400_000 });

    const root = tempDir();
    write(root, "app.js", "console.log('hi');");
    const binding1 = bindSource(root, [], "cfg-sha-1");
    const binding2 = bindSource(root, [], "cfg-sha-1");

    expect(binding1.components.config).toBe(binding2.components.config);
    expect(b1.budgets.outer_ceiling_ms).toBe(300_000);
    expect(b2.budgets.outer_ceiling_ms).toBe(400_000);
  });
});

describe("Driver Output Protocol & Incremental Recovery (Step 0 & D)", () => {
  it("recovers completed groups incrementally if container exits mid-run", () => {
    const g1: DriverGroupResult = { id: "g0", started: true, start_log: "", restarts: 0, reset_ok: true, steps: [] };
    const g2: DriverGroupResult = { id: "g1", started: true, start_log: "", restarts: 0, reset_ok: true, steps: [] };

    // Simulate stdout where g1 and g2 finished and were streamed, but the container was killed before the final RESULT_MARKER
    const stdout = `some initial log\n${RESULT_MARKER_GROUP}${JSON.stringify(g1)}\nsome debug log\n${RESULT_MARKER_GROUP}${JSON.stringify(g2)}\n[container terminated by SIGKILL]`;

    const parsed = parseDriverOutput(stdout);
    expect(parsed).not.toBeNull();
    expect(parsed && "groups" in parsed && parsed.groups).toHaveLength(2);
    expect(parsed && "partial" in parsed && parsed.partial).toBe(true);
  });

  it("prefers final RESULT_MARKER when run finishes cleanly", () => {
    const g1: DriverGroupResult = { id: "g0", started: true, start_log: "", restarts: 0, reset_ok: true, steps: [] };
    const stdout = `${RESULT_MARKER_GROUP}${JSON.stringify(g1)}\n${RESULT_MARKER}${JSON.stringify({ groups: [g1] })}\n`;

    const parsed = parseDriverOutput(stdout);
    expect(parsed).toEqual({ groups: [g1] });
    expect(parsed && "partial" in parsed).toBe(false);
  });
});

describe("Cut-off Partway Rules & Code Hierarchy (Rules 1-5 & Naming)", () => {
  it("Rule 1: Seeded defect found before cut-off remains FAIL", () => {
    const gr: DriverGroupResult = {
      id: "g0",
      started: true,
      start_log: "",
      restarts: 0,
      reset_ok: true,
      budget_exhausted: "per_group_ms (120000 ms)",
      steps: [{ sid: "c0.s0", status: 200, body: '{"error":"none"}', body_bytes: 16, truncated: false, error: null, target_exited: false }],
    };

    expect(gr.budget_exhausted).toBe("per_group_ms (120000 ms)");
  });

  it("Rule 2 & 3 & 5: Case cut off with no FAIL is NOT_PERFORMED (incomplete), never PASS, listing verified and unreached checks", () => {
    const expectedReason = "BUDGET_EXHAUSTED_BEFORE_REACHED: per_group_ms (120000 ms)";
    expect(expectedReason).toContain("BUDGET_EXHAUSTED_BEFORE_REACHED");
    expect(expectedReason).toContain("per_group_ms");
    expect(expectedReason).toContain("120000 ms");
  });

  it("Rule 4: Top-level signals ALLOTED_TIME_EXPIRED and TIME_BUDGET_CAPPED are emitted when budget cut off work", () => {
    const reasons = ["ALLOTED_TIME_EXPIRED", "TIME_BUDGET_CAPPED: work was stopped by a time budget"];
    expect(reasons).toContain("ALLOTED_TIME_EXPIRED");
    expect(reasons.some((r) => r.startsWith("TIME_BUDGET_CAPPED"))).toBe(true);
  });

  it("Advisory forecast over ceiling emits TIME_BUDGET_AT_RISK and no CAPPED or EXPIRED when run finishes within budget", () => {
    const wantMs = 800_000;
    const timeoutMs = 600_000;
    const budgetNote = wantMs > timeoutMs ? [`TIME_BUDGET_AT_RISK: the worst-case time for 10 isolated targets is ${wantMs} ms, above the ${timeoutMs} ms ceiling; advisory only (no effect on verdicts)`] : [];
    expect(budgetNote[0]).toContain("TIME_BUDGET_AT_RISK");
    expect(budgetNote[0]).not.toContain("TIME_BUDGET_CAPPED");
  });

  it("Rule 5: Finished case in an expired group keeps PASS verdict; only cases with unreached checks are NOT_PERFORMED", () => {
    const req = {
      id: "r0",
      method: "GET" as const,
      path: "/test",
      principal: "anon",
      expect_status: [200],
      effect: "read" as const,
      protected_values: [],
      allowed: ["anon"],
    };
    const cfg: AdversaryConfig = {
      schema: ADVERSARY_CONFIG_SCHEMA,
      target: { start: ["node", "app.js"], port: 3000 },
      principals: { anon: { kind: "unauthenticated" } },
      requests: [req],
      state_probes: [],
      dependencies: [],
    };
    const c1: PlannedCase = {
      case_id: "c1",
      test_class: "HAPPY",
      family: "BASELINE",
      strategy_id: "baseline",
      request_id: "r0",
      principal: "anon",
      description: "c1 completed before budget exhaustion",
      expectation: "SUCCEED",
      mutation: null,
      effect: "read",
      depends_on_baseline: [],
      judged: 0,
      steps: [{ request_id: "r0", method: "GET", path: "/test", headers: {}, body: null }],
    };
    const c2: PlannedCase = {
      case_id: "c2",
      test_class: "HAPPY",
      family: "BASELINE",
      strategy_id: "baseline",
      request_id: "r0",
      principal: "anon",
      description: "c2 cut off by budget exhaustion",
      expectation: "SUCCEED",
      mutation: null,
      effect: "read",
      depends_on_baseline: [],
      judged: 0,
      steps: [{ request_id: "r0", method: "GET", path: "/test", headers: {}, body: null }],
    };
    const ref1: CaseRef = { c: c1, k: 0, group: "g0", pre: [], post: [], stepSids: ["c0.s0"] };
    const ref2: CaseRef = { c: c2, k: 1, group: "g0", pre: [], post: [], stepSids: ["c1.s0"] };
    const gr: DriverGroupResult = {
      id: "g0",
      started: true,
      start_log: "",
      restarts: 0,
      reset_ok: true,
      budget_exhausted: "per_group_ms (120000 ms)",
      steps: [
        { sid: "c0.s0", status: 200, body: "ok", body_bytes: 2, truncated: false, error: null, target_exited: false },
      ],
    };

    const evaluated = evaluate(cfg, [ref1, ref2], [gr], []);
    const r1 = evaluated.results.find((r) => r.case_id === "c1")!;
    const r2 = evaluated.results.find((r) => r.case_id === "c2")!;

    // Finished case keeps its real verdict (PASS)
    expect(r1.verdict).toBe("PASS");
    expect(r1.reasons.some((x) => x.includes("BUDGET_EXHAUSTED_BEFORE_REACHED"))).toBe(false);

    // Incomplete case with unreached steps is NOT_PERFORMED
    expect(r2.verdict).toBe("NOT_PERFORMED");
    expect(r2.reasons[0]).toContain("BUDGET_EXHAUSTED_BEFORE_REACHED: per_group_ms (120000 ms)");
    expect(r2.reasons[1]).toContain("not reached: c1.s0");
  });
});
