import { describe, expect, it } from "vitest";
import { evaluateConfigFailsafe, STANDARD_FAILSAFE_CHECKS } from "../src/configFailsafe.js";
import { AdversaryConfigSchema } from "../src/config.js";
import type { CaseResult } from "../src/oracle.js";

const BASE_CONFIG = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3000 },
  principals: {
    user: { kind: "user", headers: { authorization: "Bearer u" } },
  },
  requests: [
    { id: "ping", method: "GET", path: "/ping", principal: "user", effect: "read" },
  ],
};

const makeCase = (id: string, verdict: "PASS" | "FAIL" | "INCONCLUSIVE" | "NOT_PERFORMED"): CaseResult => ({
  case_id: id,
  test_class: "SECURITY",
  family: "CRASH",
  strategy_id: "ADV-CRASH-DURABLE",
  request_id: "req1",
  judged_request_id: "req1",
  principal: "user",
  description: "test case",
  expectation: "SUCCEED",
  mutation: null,
  verdict,
  reasons: [],
  evidence: { status: 200 },
});

describe("Stage 9d Step 6 Config-Failsafe Oracle (D7)", () => {
  it("schema and standards references are strictly standard IDs", () => {
    for (const chk of STANDARD_FAILSAFE_CHECKS) {
      expect(chk.standards.nist_sp800_53).toMatch(/^(SC-24|IA-2|AC-3|AC-6|SC-28|SI-11|SC-8)$/);
      expect(chk.standards.csf_2_0).toMatch(/^PR\.[A-Z]{2}-\d{2}$/);
      expect(chk.standards.cobit).toMatch(/^(DSS|APO|BAI)\d{2}\.\d{2}$/);
    }
  });

  it("evaluates to INCONCLUSIVE + alert if target started but zero checks are runnable (D7 requirement)", () => {
    // BASE_CONFIG has no durable probes, no multiple principals, no dependencies, no transport, no corruption
    const cfg = AdversaryConfigSchema.parse(BASE_CONFIG);
    const evalRes = evaluateConfigFailsafe(cfg, [], true);

    expect(evalRes.runnable_count).toBe(0);
    expect(evalRes.verdict).toBe("INCONCLUSIVE");
    expect(evalRes.alerts).toContain(
      "CONFIG_FAILSAFE_ZERO_RUNNABLE: target started but zero config-failsafe checks are runnable from configuration declarations",
    );
    expect(evalRes.checks.every((c) => c.status === "NOT_PERFORMED")).toBe(true);
    expect(evalRes.checks.every((c) => c.reason !== null && c.reason.length > 0)).toBe(true);
  });

  it("handles non-runnable checks with explicit NOT_PERFORMED records and reasons (never silent omission)", () => {
    const cfg = AdversaryConfigSchema.parse({
      ...BASE_CONFIG,
      dependencies: [{ id: "dep1", env: "DEP_URL", port: 4000, ok_status: 200 }],
    });
    const evalRes = evaluateConfigFailsafe(cfg, [], false);
    const notPerf = evalRes.checks.filter((c) => c.status === "NOT_PERFORMED");
    expect(notPerf.length).toBeGreaterThan(0);
    for (const c of notPerf) {
      expect(c.reason).toBeTruthy();
      expect(c.supporting_cases).toEqual([]);
    }
  });

  it("marks legal regimes as NEEDS-SPECIFICATION by default", () => {
    const cfg = AdversaryConfigSchema.parse(BASE_CONFIG);
    const evalRes = evaluateConfigFailsafe(cfg, [], false);
    expect(evalRes.legal_regimes.length).toBeGreaterThan(0);
    for (const lr of evalRes.legal_regimes) {
      expect(lr.status).toBe("NEEDS-SPECIFICATION");
      expect(lr.reason).toContain("NEEDS-SPECIFICATION");
    }
  });

  it("reports FAIL when supporting cases fail", () => {
    const cfg = AdversaryConfigSchema.parse({
      ...BASE_CONFIG,
      dependencies: [{ id: "dep1", env: "DEP_URL", port: 4000, ok_status: 200 }],
    });
    const cases = [
      makeCase("DEPENDENCY:req1:dep:dep1:invalid_json", "FAIL"),
    ];
    const evalRes = evaluateConfigFailsafe(cfg, cases, true);
    const chk = evalRes.checks.find((c) => c.id === "CF-ERROR-HANDLING-RESILIENCE");
    expect(chk?.status).toBe("FAIL");
    expect(evalRes.verdict).toBe("FAIL");
  });

  it("reports PASS when all runnable checks have passing supporting cases", () => {
    const cfg = AdversaryConfigSchema.parse({
      ...BASE_CONFIG,
      dependencies: [{ id: "dep1", env: "DEP_URL", port: 4000, ok_status: 200 }],
    });
    const cases = [
      makeCase("DEPENDENCY:req1:dep:dep1:invalid_json", "PASS"),
    ];
    const evalRes = evaluateConfigFailsafe(cfg, cases, true);
    const chk = evalRes.checks.find((c) => c.id === "CF-ERROR-HANDLING-RESILIENCE");
    expect(chk?.status).toBe("PASS");
    expect(evalRes.verdict).toBe("PASS");
  });

  it("checklist record alone cannot manufacture a PASS without supporting cases", () => {
    const cfg = AdversaryConfigSchema.parse({
      ...BASE_CONFIG,
      dependencies: [{ id: "dep1", env: "DEP_URL", port: 4000, ok_status: 200 }],
    });
    // No cases executed
    const evalRes = evaluateConfigFailsafe(cfg, [], true);
    const chk = evalRes.checks.find((c) => c.id === "CF-ERROR-HANDLING-RESILIENCE");
    expect(chk?.status).toBe("NOT_PERFORMED");
    expect(evalRes.verdict).toBe("INCONCLUSIVE");
  });
});
