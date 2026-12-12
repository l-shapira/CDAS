import { describe, expect, it } from "vitest";
import {
  buildEndpointProbeGroups, emptyAttackProbesRecord, finishAttackProbes, judgeCookieFlags, judgeCors, judgeEndpointProbes,
  judgeSecurityHeaders, judgeSensitivePaths, PROBE_GROUP_IDS, SENSITIVE_PATHS, type ProbeEndpoint,
} from "../src/index.js";
import type { DriverGroupResult, DriverStepResult } from "../src/driver.js";

const step = (sid: string, over: Partial<DriverStepResult> = {}): DriverStepResult =>
  ({ sid, status: 200, body: "", body_bytes: 0, truncated: false, error: null, target_exited: false, ...over });

const group = (id: string, steps: DriverStepResult[], over: Partial<DriverGroupResult> = {}): DriverGroupResult =>
  ({ id, started: true, start_log: "", restarts: 0, reset_ok: true, steps, ...over });

describe("Stage 16b work item 3: judgeSensitivePaths", () => {
  it("flags a sensitive path that answers 2xx with a body different from the nonexistent-path baseline", () => {
    const steps = [step("baseline", { status: 404, body: "not found", body_bytes: 9 }), step("p0", { status: 200, body: "DB_HOST=1\nDB_PASS=x", body_bytes: 19 })];
    const { findings, reasons } = judgeSensitivePaths(group(PROBE_GROUP_IDS.sensitive_paths, steps));
    expect(reasons).toEqual([]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.url).toBe(SENSITIVE_PATHS[0]);
    expect(findings[0]!.verdict).toBe("FAIL");
  });

  it("does not flag a path whose body matches the nonexistent-path baseline (an SPA/catch-all fallback)", () => {
    const steps = [step("baseline", { status: 200, body: "<html>app shell</html>", body_bytes: 23 }), step("p0", { status: 200, body: "<html>app shell</html>", body_bytes: 23 })];
    const { findings } = judgeSensitivePaths(group(PROBE_GROUP_IDS.sensitive_paths, steps));
    expect(findings).toEqual([]);
  });

  it("does not flag a non-2xx response", () => {
    const steps = [step("baseline", { status: 404, body: "nf" }), step("p0", { status: 403, body: "forbidden" })];
    const { findings } = judgeSensitivePaths(group(PROBE_GROUP_IDS.sensitive_paths, steps));
    expect(findings).toEqual([]);
  });

  it("reports a reason when the group never started", () => {
    const { findings, reasons } = judgeSensitivePaths(group(PROBE_GROUP_IDS.sensitive_paths, [], { started: false, start_log: "boom" }));
    expect(findings).toEqual([]);
    expect(reasons).toEqual(["boom"]);
  });

  it("reports a reason when no group is present at all", () => {
    const { findings, reasons } = judgeSensitivePaths(undefined);
    expect(findings).toEqual([]);
    expect(reasons.length).toBe(1);
  });
});

describe("Stage 16b work item 3: judgeSecurityHeaders", () => {
  it("flags each missing security header, clickjacking protection, and a version banner", () => {
    const steps = [step("root", { headers: [{ name: "server", value: "nginx/1.18.0" }] })];
    const { findings } = judgeSecurityHeaders(group(PROBE_GROUP_IDS.security_headers, steps));
    const rules = findings.map((f) => f.rule_id);
    expect(rules).toContain("CDAS-MISSING-HEADER-CONTENT-SECURITY-POLICY");
    expect(rules).toContain("CDAS-MISSING-HEADER-X-CONTENT-TYPE-OPTIONS");
    expect(rules).toContain("CDAS-MISSING-HEADER-REFERRER-POLICY");
    expect(rules).toContain("CDAS-MISSING-HEADER-FRAME");
    expect(rules).toContain("CDAS-VERSION-BANNER");
    expect(rules).toContain("CDAS-HSTS-NOT-APPLICABLE");
    expect(findings.find((f) => f.rule_id === "CDAS-HSTS-NOT-APPLICABLE")!.verdict).toBe("INCONCLUSIVE");
  });

  it("does not flag headers that are present (CSP frame-ancestors satisfies clickjacking protection)", () => {
    const steps = [step("root", { headers: [
      { name: "content-security-policy", value: "default-src 'self'; frame-ancestors 'none'" },
      { name: "x-content-type-options", value: "nosniff" },
      { name: "referrer-policy", value: "no-referrer" },
    ] })];
    const { findings } = judgeSecurityHeaders(group(PROBE_GROUP_IDS.security_headers, steps));
    const rules = findings.map((f) => f.rule_id);
    expect(rules).not.toContain("CDAS-MISSING-HEADER-CONTENT-SECURITY-POLICY");
    expect(rules).not.toContain("CDAS-MISSING-HEADER-X-CONTENT-TYPE-OPTIONS");
    expect(rules).not.toContain("CDAS-MISSING-HEADER-REFERRER-POLICY");
    expect(rules).not.toContain("CDAS-MISSING-HEADER-FRAME");
    expect(rules).not.toContain("CDAS-VERSION-BANNER");
  });

  it("is deterministic (same fixture twice gives identical findings in the same order)", () => {
    const steps = [step("root", { headers: [{ name: "x-powered-by", value: "Express 4.18.2" }] })];
    const a = judgeSecurityHeaders(group(PROBE_GROUP_IDS.security_headers, steps));
    const b = judgeSecurityHeaders(group(PROBE_GROUP_IDS.security_headers, steps));
    expect(a).toEqual(b);
  });
});

describe("Stage 16b work item 3: judgeCookieFlags", () => {
  it("flags a cookie missing HttpOnly or SameSite", () => {
    const steps = [step("root", { transport: { hsts: null, location: null, cookies: [{ name: "session", secure: true, http_only: false, same_site: null }] } })];
    const { findings } = judgeCookieFlags(group(PROBE_GROUP_IDS.cookie_flags, steps));
    expect(findings.map((f) => f.rule_id).sort()).toEqual(["CDAS-COOKIE-NO-HTTPONLY", "CDAS-COOKIE-NO-SAMESITE"]);
  });

  it("does not flag a cookie with both HttpOnly and SameSite set", () => {
    const steps = [step("root", { transport: { hsts: null, location: null, cookies: [{ name: "session", secure: true, http_only: true, same_site: "Lax" }] } })];
    const { findings } = judgeCookieFlags(group(PROBE_GROUP_IDS.cookie_flags, steps));
    expect(findings).toEqual([]);
  });

  it("reports NOT_PERFORMED (a reason) when no cookie was observed, never a silent skip", () => {
    const steps = [step("root", { transport: { hsts: null, location: null, cookies: [] } })];
    const { findings, reasons } = judgeCookieFlags(group(PROBE_GROUP_IDS.cookie_flags, steps));
    expect(findings).toEqual([]);
    expect(reasons.length).toBe(1);
  });
});

describe("Stage 16b work item 3: judgeCors", () => {
  it("flags a reflected foreign origin with credentials allowed", () => {
    const steps = [step("root", { headers: [
      { name: "access-control-allow-origin", value: "https://cdas-probe-attacker.test" },
      { name: "access-control-allow-credentials", value: "true" },
    ] })];
    const { findings } = judgeCors(group(PROBE_GROUP_IDS.cors, steps));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.verdict).toBe("FAIL");
  });

  it("flags wildcard origin combined with credentials allowed", () => {
    const steps = [step("root", { headers: [{ name: "access-control-allow-origin", value: "*" }, { name: "access-control-allow-credentials", value: "true" }] })];
    const { findings } = judgeCors(group(PROBE_GROUP_IDS.cors, steps));
    expect(findings).toHaveLength(1);
  });

  it("does not flag a wildcard origin without credentials (an intentional public API)", () => {
    const steps = [step("root", { headers: [{ name: "access-control-allow-origin", value: "*" }] })];
    const { findings } = judgeCors(group(PROBE_GROUP_IDS.cors, steps));
    expect(findings).toEqual([]);
  });

  it("does not flag the absence of any CORS header", () => {
    const steps = [step("root", { headers: [] })];
    const { findings, reasons } = judgeCors(group(PROBE_GROUP_IDS.cors, steps));
    expect(findings).toEqual([]);
    expect(reasons).toEqual([]);
  });
});

describe("Stage 16b work item 4: finishAttackProbes / emptyAttackProbesRecord", () => {
  it("emptyAttackProbesRecord reports NOT_PERFORMED with the 5 not-yet-wired probes, never silently", () => {
    const rec = emptyAttackProbesRecord();
    expect(rec.status).toBe("NOT_PERFORMED");
    expect(rec.probes).toHaveLength(5);
    for (const p of rec.probes) { expect(p.status).toBe("NOT_PERFORMED"); expect(p.reasons.length).toBe(1); }
  });

  it("finishAttackProbes is PARTIAL when the 4 wired probes ran clean but the 5 unwired ones remain NOT_PERFORMED", () => {
    const groups: DriverGroupResult[] = [
      group(PROBE_GROUP_IDS.sensitive_paths, [step("baseline", { status: 404, body: "nf" }), ...SENSITIVE_PATHS.map((_p, i) => step(`p${i}`, { status: 404, body: "nf" }))]),
      group(PROBE_GROUP_IDS.security_headers, [step("root", { headers: [{ name: "content-security-policy", value: "default-src 'self'" }, { name: "x-content-type-options", value: "nosniff" }, { name: "referrer-policy", value: "no-referrer" }, { name: "x-frame-options", value: "DENY" }] })]),
      group(PROBE_GROUP_IDS.cookie_flags, [step("root", { transport: { hsts: null, location: null, cookies: [] } })]),
      group(PROBE_GROUP_IDS.cors, [step("root", { headers: [] })]),
    ];
    const rec = finishAttackProbes(groups);
    expect(rec.status).toBe("PARTIAL");
    // cookie_flags reports NOT_PERFORMED here because the fixture's response set no cookie (nothing to evaluate), not a bug.
    expect(rec.probes.filter((p) => p.status === "PERFORMED").map((p) => p.id).sort()).toEqual(["cors", "security_headers", "sensitive_paths"]);
    expect(rec.probes.filter((p) => p.status === "NOT_PERFORMED")).toHaveLength(6);
    // security_headers still emits the HSTS-not-applicable INCONCLUSIVE finding even when the probe itself is PERFORMED.
    expect(rec.findings.some((f) => f.rule_id === "CDAS-HSTS-NOT-APPLICABLE")).toBe(true);
    expect(rec.summary.inconclusive).toBeGreaterThan(0);
  });

  it("is deterministic: the same groups fixture run twice yields identical findings and summary", () => {
    const groups: DriverGroupResult[] = [
      group(PROBE_GROUP_IDS.sensitive_paths, [step("baseline", { status: 404, body: "nf" }), step("p0", { status: 200, body: "leak", body_bytes: 4 })]),
      group(PROBE_GROUP_IDS.security_headers, [step("root", { headers: [] })]),
      group(PROBE_GROUP_IDS.cookie_flags, [step("root", { transport: { hsts: null, location: null, cookies: [] } })]),
      group(PROBE_GROUP_IDS.cors, [step("root", { headers: [] })]),
    ];
    expect(finishAttackProbes(groups)).toEqual(finishAttackProbes(groups));
  });
});

describe("Stage 16b work item 4: the 5 inventory-dependent rows (buildEndpointProbeGroups / judgeEndpointProbes)", () => {
  const baselineGroup = group(PROBE_GROUP_IDS.sensitive_paths, [step("baseline", { status: 404, body: "not found" })]);

  it("marks endpoint-specific rows NOT_APPLICABLE when completed discovery found no applicable HTTP endpoints", () => {
    const { plans } = buildEndpointProbeGroups([]);
    const { outcomes, findings } = judgeEndpointProbes([baselineGroup], plans, "not found");
    expect(findings).toEqual([]);
    expect(outcomes).toHaveLength(5);
    for (const o of outcomes) { expect(o.status).toBe("NOT_APPLICABLE"); expect(o.reasons[0]).toMatch(/^NOT_APPLICABLE:/); }
  });

  it("keeps endpoint-specific rows NOT_PERFORMED when endpoint discovery itself is unavailable", () => {
    const rec = finishAttackProbes([baselineGroup], undefined);
    expect(rec.probes.filter(p => ["forced_browsing", "login_lockout", "user_enumeration", "oversized_page", "default_race"].includes(p.id))).toHaveLength(5);
    for (const p of rec.probes.filter(p => p.id === "forced_browsing" || p.id === "login_lockout" || p.id === "user_enumeration" || p.id === "oversized_page" || p.id === "default_race")) {
      expect(p.status).toBe("NOT_PERFORMED");
      expect(p.reasons[0]).not.toMatch(/^NOT_APPLICABLE:/);
    }
  });

  it("forced_browsing FAILs when a protected endpoint answers 2xx with a body distinct from the baseline, for all 3 credential variants", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "GET", path: "/admin/report", protected: true }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()][0]!;
    const driverGroups: DriverGroupResult[] = [baselineGroup, group(g0[0], [
      step("none", { status: 200, body: "secret report" }),
      step("badsig", { status: 200, body: "secret report" }),
      step("algnone", { status: 200, body: "secret report" }),
    ])];
    const { outcomes, findings } = judgeEndpointProbes(driverGroups, plans, "not found");
    const fb = outcomes.find((o) => o.id === "forced_browsing")!;
    expect(fb.status).toBe("PERFORMED");
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.probe === "forced_browsing" && f.verdict === "FAIL")).toBe(true);
  });

  it("forced_browsing is clean when the protected endpoint rejects every variant (401/403)", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "GET", path: "/admin/report", protected: true }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()][0]!;
    const driverGroups: DriverGroupResult[] = [baselineGroup, group(g0[0], [
      step("none", { status: 401, body: "" }), step("badsig", { status: 401, body: "" }), step("algnone", { status: 401, body: "" }),
    ])];
    const { outcomes, findings } = judgeEndpointProbes(driverGroups, plans, "not found");
    expect(outcomes.find((o) => o.id === "forced_browsing")!.status).toBe("PERFORMED");
    expect(findings).toEqual([]);
  });

  it("login_lockout FAILs when a burst of wrong-credential attempts never throttles", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "POST", path: "/api/login", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:login_lockout"))!;
    const steps = g0[1].map((s) => step(s.sid, { status: 401 }));
    const { outcomes, findings } = judgeEndpointProbes([group(g0[0], steps)], plans, undefined);
    expect(outcomes.find((o) => o.id === "login_lockout")!.status).toBe("PERFORMED");
    expect(findings).toHaveLength(1);
    expect(findings[0]!.rule_id).toBe("CDAS-NO-LOGIN-THROTTLE");
  });

  it("login_lockout is clean when a 429 appears in the burst", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "POST", path: "/api/login", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:login_lockout"))!;
    const steps = g0[1].map((s, i) => step(s.sid, { status: i === g0[1].length - 1 ? 429 : 401 }));
    const { outcomes, findings } = judgeEndpointProbes([group(g0[0], steps)], plans, undefined);
    expect(outcomes.find((o) => o.id === "login_lockout")!.status).toBe("PERFORMED");
    expect(findings).toEqual([]);
  });

  it("user_enumeration FAILs when a known vs. nonexistent identity differ in status", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "POST", path: "/api/login", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:user_enumeration"))!;
    const driverGroups: DriverGroupResult[] = [group(g0[0], [step("known", { status: 401, body: "bad password" }), step("unknown", { status: 404, body: "no such user" })])];
    const { outcomes, findings } = judgeEndpointProbes(driverGroups, plans, undefined);
    expect(outcomes.find((o) => o.id === "user_enumeration")!.status).toBe("PERFORMED");
    expect(findings).toHaveLength(1);
    expect(findings[0]!.rule_id).toBe("CDAS-USER-ENUMERATION");
  });

  it("user_enumeration is clean when known and nonexistent identities answer identically", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "POST", path: "/api/login", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:user_enumeration"))!;
    const driverGroups: DriverGroupResult[] = [group(g0[0], [step("known", { status: 401, body: "invalid credentials" }), step("unknown", { status: 401, body: "invalid credentials" })])];
    const { outcomes, findings } = judgeEndpointProbes(driverGroups, plans, undefined);
    expect(outcomes.find((o) => o.id === "user_enumeration")!.status).toBe("PERFORMED");
    expect(findings).toEqual([]);
  });

  it("oversized_page FAILs when a large page-size parameter returns an unbounded response", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "GET", path: "/api/items", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:oversized_page"))!;
    const steps = g0[1].map((s) => s.sid === "baseline" ? step("baseline", { status: 200, body_bytes: 500 }) : step(s.sid, { status: 200, body_bytes: 2_000_000 }));
    const { outcomes, findings } = judgeEndpointProbes([group(g0[0], steps)], plans, undefined);
    expect(outcomes.find((o) => o.id === "oversized_page")!.status).toBe("PERFORMED");
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.every((f) => f.rule_id === "CDAS-UNBOUNDED-PAGE")).toBe(true);
  });

  it("oversized_page is clean when the large-parameter responses stay the same size as the baseline", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "GET", path: "/api/items", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:oversized_page"))!;
    const steps = g0[1].map((s) => step(s.sid, { status: 200, body_bytes: 500 }));
    const { outcomes, findings } = judgeEndpointProbes([group(g0[0], steps)], plans, undefined);
    expect(outcomes.find((o) => o.id === "oversized_page")!.status).toBe("PERFORMED");
    expect(findings).toEqual([]);
  });

  it("default_race FAILs when both concurrent requests against a single-use-shaped endpoint succeed", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "POST", path: "/api/coupons/redeem", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:default_race"))!;
    const driverGroups: DriverGroupResult[] = [group(g0[0], [step("m0", { status: 200 }), step("m1", { status: 200 })])];
    const { outcomes, findings } = judgeEndpointProbes(driverGroups, plans, undefined);
    expect(outcomes.find((o) => o.id === "default_race")!.status).toBe("PERFORMED");
    expect(findings).toHaveLength(1);
    expect(findings[0]!.rule_id).toBe("CDAS-DEFAULT-RACE");
  });

  it("default_race is clean when only one of the two concurrent requests succeeds", () => {
    const endpoints: ProbeEndpoint[] = [{ method: "POST", path: "/api/coupons/redeem", protected: false }];
    const { groups, plans } = buildEndpointProbeGroups(endpoints);
    const g0 = [...groups.entries()].find(([id]) => id.startsWith("probe:default_race"))!;
    const driverGroups: DriverGroupResult[] = [group(g0[0], [step("m0", { status: 200 }), step("m1", { status: 409 })])];
    const { outcomes, findings } = judgeEndpointProbes(driverGroups, plans, undefined);
    expect(outcomes.find((o) => o.id === "default_race")!.status).toBe("PERFORMED");
    expect(findings).toEqual([]);
  });

  it("finishAttackProbes is fully PERFORMED when every row has matching endpoints and runs clean", () => {
    const endpoints: ProbeEndpoint[] = [
      { method: "GET", path: "/admin/report", protected: true },
      { method: "POST", path: "/api/login", protected: false },
      { method: "GET", path: "/api/items", protected: false },
      { method: "POST", path: "/api/coupons/redeem", protected: false },
    ];
    const { groups: epGroups, plans } = buildEndpointProbeGroups(endpoints);
    const groups: DriverGroupResult[] = [
      group(PROBE_GROUP_IDS.sensitive_paths, [step("baseline", { status: 404, body: "nf" }), ...SENSITIVE_PATHS.map((_p, i) => step(`p${i}`, { status: 404, body: "nf" }))]),
      group(PROBE_GROUP_IDS.security_headers, [step("root", { headers: [{ name: "content-security-policy", value: "default-src 'self'" }, { name: "x-content-type-options", value: "nosniff" }, { name: "referrer-policy", value: "no-referrer" }, { name: "x-frame-options", value: "DENY" }] })]),
      group(PROBE_GROUP_IDS.cookie_flags, [step("root", { transport: { hsts: null, location: null, cookies: [{ name: "sid", secure: true, http_only: true, same_site: "Lax" }] } })]),
      group(PROBE_GROUP_IDS.cors, [step("root", { headers: [] })]),
    ];
    for (const [id, planSteps] of epGroups) {
      if (id.startsWith("probe:forced_browsing")) groups.push(group(id, [step("none", { status: 401 }), step("badsig", { status: 401 }), step("algnone", { status: 401 })]));
      else if (id.startsWith("probe:login_lockout")) groups.push(group(id, planSteps.map((s, i) => step(s.sid, { status: i === planSteps.length - 1 ? 429 : 401 }))));
      else if (id.startsWith("probe:user_enumeration")) groups.push(group(id, [step("known", { status: 401, body: "x" }), step("unknown", { status: 401, body: "x" })]));
      else if (id.startsWith("probe:oversized_page")) groups.push(group(id, planSteps.map((s) => step(s.sid, { status: 200, body_bytes: 500 }))));
      else if (id.startsWith("probe:default_race")) groups.push(group(id, [step("m0", { status: 200 }), step("m1", { status: 409 })]));
    }
    const rec = finishAttackProbes(groups, plans);
    expect(rec.status).toBe("PERFORMED");
    expect(rec.probes.every((p) => p.status === "PERFORMED")).toBe(true);
  });
});
