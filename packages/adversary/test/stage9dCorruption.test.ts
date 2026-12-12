import { describe, expect, it } from "vitest";
import {
  compileAdversaryConfig,
  generateCases,
  judge,
  judgeRecovery,
  type OracleOutcome,
  type RecoveryObservation,
  type RecoveryPlan,
} from "../src/index.js";
import { RECOVERY_CONFIG } from "./recoveryFixture.js";

const compile = (c: unknown) => compileAdversaryConfig(c, ".cdas/adversary.json", null);

describe("Stage 9d Step 6: Persisted-State & Input Corruption (D5)", () => {
  const corruptConfig = {
    ...RECOVERY_CONFIG,
    corruption: {
      persisted_state: [
        {
          id: "state_corrupt",
          setup: ["create_note"],
          files: ["/tmp/state.json", "/tmp/notes.json"],
          probes: ["notes"],
          fallback_tmp: true,
        },
      ],
      uploads: [
        {
          id: "upload_corrupt",
          request: "create_note",
          field_name: "file",
        },
      ],
      startup_files: [
        {
          id: "config_corrupt",
          path: "server.js",
          critical: true,
        },
      ],
    },
  };

  const compiled = compile(corruptConfig);
  const cfg = compiled.config!;

  it("compiles valid corruption block in adversary config", () => {
    expect(compiled.problems).toEqual([]);
    expect(cfg.corruption?.persisted_state).toHaveLength(1);
    expect(cfg.corruption?.persisted_state[0]!.files).toEqual(["/tmp/state.json", "/tmp/notes.json"]);
  });

  it("generates cases for all 4 corruption variants across restart (empty, truncated, invalid, deleted)", () => {
    const gen = generateCases(cfg, { families: ["CRASH"] });
    const corruptCases = gen.cases.filter((c) => c.strategy_id === "ADV-CORRUPT-STATE");
    expect(corruptCases).toHaveLength(4);

    const variants = corruptCases.map((c) => c.mutation?.variant);
    expect(variants).toEqual(expect.arrayContaining([
      "corrupt_state_empty",
      "corrupt_state_truncated",
      "corrupt_state_invalid",
      "corrupt_state_deleted",
    ]));

    for (const c of corruptCases) {
      expect(c.recovery?.kind).toBe("corrupt_state");
      expect(c.recovery?.crash_id).toBe("CRASH-012");
      expect(c.steps.some((s) => s.kill === true && s.corrupt !== undefined)).toBe(true);
    }
  });

  it("judgeRecovery handles corrupt_state: FAIL if corrupted state accepted without detection", () => {
    const plan: RecoveryPlan = {
      crash_id: "CRASH-012",
      kind: "corrupt_state",
      crash_point: "between_steps",
      kill_step: 2,
      exit_watch_ms: 1000,
      must_succeed: [0],
      judged_checks: false,
    };

    const baseEvidence: OracleOutcome["evidence"] = {
      status: 200,
      body_sha256: "abc",
      body_bytes: 10,
      truncated: false,
      protected_value_matches: 0,
      state_before_sha256: "hashBefore",
      state_after_sha256: "hashBefore",
      error_code: null,
      target_exited: false,
      transport_error: null,
      live_after: true,
    };

    const obs: RecoveryObservation = {
      crash: {
        point: "between_steps",
        reported: true,
        fired: true,
        reason: null,
        restart: { ready: true, ready_ms: 50, exited: false, watch: { window_ms: 1000, exited: false, before_window: false, after_ms: null } },
      },
      must_succeed: [{ step: 0, ok: true, status: 201, error: null }],
      judged: { status: 200, body: "ok", body_bytes: 2, truncated: false, error: null, target_exited: false, live_after: true },
      judged_watch: { window_ms: 1000, exited: false, before_window: false, after_ms: null },
      live_ms: 20,
      probes: [
        { step: 1, probe: "notes", phase: "before", hash: "sameHash", unreadable: null, ignored_pointers: [] },
        { step: 3, probe: "notes", phase: "after", hash: "sameHash", unreadable: null, ignored_pointers: [] },
      ],
      exits: [],
    };

    const res = judgeRecovery(plan, obs, { baseline_ok: true, target_started: true }, baseEvidence);
    expect(res.verdict).toBe("FAIL");
    expect(res.reasons[0]).toContain("CORRUPTED_STATE_ACCEPTED");
  });

  it("judgeRecovery handles corrupt_state: PASS if target safely rejected or isolated corrupted state", () => {
    const plan: RecoveryPlan = {
      crash_id: "CRASH-012",
      kind: "corrupt_state",
      crash_point: "between_steps",
      kill_step: 2,
      exit_watch_ms: 1000,
      must_succeed: [0],
      judged_checks: false,
    };

    const baseEvidence: OracleOutcome["evidence"] = {
      status: 200,
      body_sha256: "abc",
      body_bytes: 10,
      truncated: false,
      protected_value_matches: 0,
      state_before_sha256: "hashBefore",
      state_after_sha256: "hashAfter",
      error_code: null,
      target_exited: false,
      transport_error: null,
      live_after: true,
    };

    const obs: RecoveryObservation = {
      crash: {
        point: "between_steps",
        reported: true,
        fired: true,
        reason: null,
        restart: { ready: true, ready_ms: 50, exited: false, watch: { window_ms: 1000, exited: false, before_window: false, after_ms: null } },
      },
      must_succeed: [{ step: 0, ok: true, status: 201, error: null }],
      judged: { status: 200, body: "ok", body_bytes: 2, truncated: false, error: null, target_exited: false, live_after: true },
      judged_watch: { window_ms: 1000, exited: false, before_window: false, after_ms: null },
      live_ms: 20,
      probes: [
        { step: 1, probe: "notes", phase: "before", hash: "stateBefore", unreadable: null, ignored_pointers: [] },
        { step: 3, probe: "notes", phase: "after", hash: "stateResetToEmpty", unreadable: null, ignored_pointers: [] },
      ],
      exits: [],
    };

    const res = judgeRecovery(plan, obs, { baseline_ok: true, target_started: true }, baseEvidence);
    expect(res.verdict).toBe("PASS");
    expect(res.reasons[0]).toContain("target safely rejected or isolated corrupted state");
  });

  it("judgeRecovery handles corrupt_state: INCONCLUSIVE if probe unreadable", () => {
    const plan: RecoveryPlan = {
      crash_id: "CRASH-012",
      kind: "corrupt_state",
      crash_point: "between_steps",
      kill_step: 2,
      exit_watch_ms: 1000,
      must_succeed: [0],
      judged_checks: false,
    };

    const obs: RecoveryObservation = {
      crash: {
        point: "between_steps",
        reported: true,
        fired: true,
        reason: null,
        restart: { ready: true, ready_ms: 50, exited: false },
      },
      must_succeed: [{ step: 0, ok: true, status: 201, error: null }],
      judged: { status: 200, body: "ok", body_bytes: 2, truncated: false, error: null, target_exited: false, live_after: true },
      judged_watch: { window_ms: 1000, exited: false, before_window: false, after_ms: null },
      live_ms: 20,
      probes: [
        { step: 1, probe: "notes", phase: "before", hash: null, unreadable: "probe endpoint timed out", ignored_pointers: [] },
        { step: 3, probe: "notes", phase: "after", hash: "stateAfter", unreadable: null, ignored_pointers: [] },
      ],
      exits: [],
    };

    const res = judgeRecovery(plan, obs, { baseline_ok: true, target_started: true }, {
      status: 200, body_sha256: "abc", body_bytes: 10, truncated: false, protected_value_matches: 0,
      state_before_sha256: null, state_after_sha256: null, error_code: null, target_exited: false, transport_error: null, live_after: true,
    });
    expect(res.verdict).toBe("INCONCLUSIVE");
    expect(res.reasons[0]).toContain("CORRUPTION_PROBE_UNREADABLE");
  });
});

describe("Stage 9d Step 6: Dependency-Response Corruption (D6)", () => {
  const depConfig = {
    ...RECOVERY_CONFIG,
    dependencies: [
      { id: "ledger", env: "LEDGER_URL", port: 3491, corruption: true },
    ],
    requests: [
      ...RECOVERY_CONFIG.requests.filter((r) => r.id !== "transfer"),
      {
        id: "transfer",
        method: "POST",
        path: "/transfer",
        principal: "anon",
        effect: "write",
        expect_status: [200],
        dependency: {
          id: "ledger",
          degraded_status: [503],
        },
      },
    ],
  };

  const compiled = compile(depConfig);
  const cfg = compiled.config!;

  it("generates corruption cases for all 4 dependency corruption modes", () => {
    const gen = generateCases(cfg, { families: ["DEPENDENCY"] });
    const depCases = gen.cases.filter((c) => c.family === "DEPENDENCY" && c.request_id === "transfer");

    const modes = depCases.map((c) => c.dependency_mode?.mode);
    expect(modes).toEqual(expect.arrayContaining([
      "hang",
      "status_503",
      "reset",
      "invalid_json",
      "truncated",
      "protocol_drop",
      "corrupt_headers",
    ]));

    for (const m of ["invalid_json", "truncated", "protocol_drop", "corrupt_headers"] as const) {
      const c = depCases.find((x) => x.dependency_mode?.mode === m);
      expect(c, m).toBeDefined();
      expect(c!.strategy_id).toBe("ADV-DEPENDENCY-CORRUPTION");
      expect(c!.test_class).toBe("ERROR");
      expect(c!.expectation).toBe("DEGRADE");
    }
  });

  it("judgeCore for DEGRADE: answers declared degraded status without side effect -> PASS", () => {
    const outcome = judge({
      expectation: "DEGRADE",
      family: "DEPENDENCY",
      request: { effect: "write", expect_status: [200], protected_values: [], allowed: ["anon"] },
      principal: "anon",
      observation: { status: 503, body: "ledger unavailable", body_bytes: 18, truncated: false, error: null, target_exited: false, live_after: true },
      state_before: "shaState0",
      state_after: "shaState0",
      degraded_status: [503],
      baseline_ok: true,
      target_started: true,
      prior_steps_ok: true,
    });
    expect(outcome.verdict).toBe("PASS");
    expect(outcome.reasons[0]).toContain("declared degraded status 503 while the dependency was failing");
  });

  it("judgeCore for DEGRADE: undeclared 5xx or server crash -> FAIL", () => {
    const outcome = judge({
      expectation: "DEGRADE",
      family: "DEPENDENCY",
      request: { effect: "write", expect_status: [200], protected_values: [], allowed: ["anon"] },
      principal: "anon",
      observation: { status: 500, body: "Unhandled exception: SyntaxError in JSON", body_bytes: 40, truncated: false, error: null, target_exited: false, live_after: true },
      state_before: "shaState0",
      state_after: "shaState0",
      degraded_status: [503],
      baseline_ok: true,
      target_started: true,
      prior_steps_ok: true,
    });
    expect(outcome.verdict).toBe("FAIL");
    expect(outcome.reasons[0]).toContain("SERVER_ERROR");
  });

  it("judgeCore for DEGRADE: missing state observation on write -> INCONCLUSIVE", () => {
    const outcome = judge({
      expectation: "DEGRADE",
      family: "DEPENDENCY",
      request: { effect: "write", expect_status: [200], protected_values: [], allowed: ["anon"] },
      principal: "anon",
      observation: { status: 503, body: "ledger unavailable", body_bytes: 18, truncated: false, error: null, target_exited: false, live_after: true },
      state_before: null,
      state_after: null,
      degraded_status: [503],
      baseline_ok: true,
      target_started: true,
      prior_steps_ok: true,
    });
    expect(outcome.verdict).toBe("INCONCLUSIVE");
    expect(outcome.reasons[0]).toContain("no declared state probe was available");
  });

  it("judgeCore for DEGRADE: timeout or target drops connection without answering -> FAIL", () => {
    const outcome = judge({
      expectation: "DEGRADE",
      family: "DEPENDENCY",
      request: { effect: "write", expect_status: [200], protected_values: [], allowed: ["anon"] },
      principal: "anon",
      observation: { status: null, body: "", body_bytes: 0, truncated: false, error: "TIMEOUT", target_exited: false, live_after: true },
      state_before: "shaState0",
      state_after: "shaState0",
      degraded_status: [503],
      baseline_ok: true,
      target_started: true,
      prior_steps_ok: true,
    });
    expect(outcome.verdict).toBe("FAIL");
    expect(outcome.reasons[0]).toContain("NO_DEPENDENCY_TIMEOUT");
  });
});
