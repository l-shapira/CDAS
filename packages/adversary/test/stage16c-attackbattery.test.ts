import { describe, expect, it } from "vitest";
import { WORKFLOW_CONFIG } from "./workflowFixture.js";
import { compileAdversaryConfig, generateCases, type PlannedCase } from "../src/index.js";

/** Stage 16c: MASS_ASSIGNMENT and ENTITLEMENT, built on top of the Stage 9b WORKFLOW_CONFIG fixture (pure schema + generation; no server). */

function withExtras(extra: Record<string, unknown>): unknown {
  const cfg = JSON.parse(JSON.stringify(WORKFLOW_CONFIG)) as typeof WORKFLOW_CONFIG & Record<string, unknown>;
  const create = (cfg.requests as Array<Record<string, unknown>>).find((r) => r.id === "project_create")!;
  (create.fields as unknown[]).push({
    pointer: "/role", in: "body", type: "string",
    mass_assignment: { inject: "admin", probe: "projects", pointer: "/items/0/role", expect: "member" },
  });
  return { ...cfg, ...extra };
}

const compile = (raw: unknown): ReturnType<typeof compileAdversaryConfig>["config"] => {
  const l = compileAdversaryConfig(raw, "p", null);
  if (l.config === null) throw new Error(l.problems.join(" | "));
  return l.config;
};

describe("Stage 16c MASS_ASSIGNMENT", () => {
  it("compiles a declared mass_assignment field and generates one STATE_EQUALS case", () => {
    const cfg = compile(withExtras({}));
    const g = generateCases(cfg, { families: ["MASS_ASSIGNMENT"] });
    const cases = g.cases.filter((c) => c.family === "MASS_ASSIGNMENT");
    expect(cases).toHaveLength(1);
    const c = cases[0]!;
    expect(c.expectation).toBe("STATE_EQUALS");
    expect(c.fail_code).toBe("MASS_ASSIGNMENT_ACCEPTED");
    expect(c.state_equals).toEqual({ probe: "projects", equals: [{ pointer: "/items/0/role", value: "member" }] });
    expect(c.probe_ids).toEqual(["projects"]);
    expect(JSON.parse(c.steps[0]!.body!)).toMatchObject({ name: "apollo", role: "admin" });
    expect(c.principal).toBe("alice"); // the request's OWN allowed principal, not a forged identity
  });

  it("rejects inject equal to expect (vacuous case) and an unknown probe", () => {
    const bad1 = withExtras({});
    (((bad1 as Record<string, unknown>).requests as Array<Record<string, unknown>>).find((r) => r.id === "project_create")!.fields as Array<Record<string, unknown>>)[1]!.mass_assignment = { inject: "x", probe: "projects", pointer: "/items/0/role", expect: "x" };
    expect(compileAdversaryConfig(bad1, "p", null).problems.some((p) => p.includes("equal to expect"))).toBe(true);

    const bad2 = withExtras({});
    (((bad2 as Record<string, unknown>).requests as Array<Record<string, unknown>>).find((r) => r.id === "project_create")!.fields as Array<Record<string, unknown>>)[1]!.mass_assignment = { inject: "admin", probe: "no-such-probe", pointer: "/items/0/role", expect: "member" };
    expect(compileAdversaryConfig(bad2, "p", null).problems.some((p) => p.includes("unknown state probe"))).toBe(true);
  });
});

describe("Stage 16c ENTITLEMENT", () => {
  const entitled = (extra: Record<string, unknown> = {}): unknown =>
    withExtras({ entitlements: [{ id: "paid_codes", request: "code_use", without_principals: ["bob"] }], ...extra });

  it("compiles a declared entitlement and generates one MUST_REJECT case per without_principals member", () => {
    const cfg = compile(entitled());
    const g = generateCases(cfg, { families: ["ENTITLEMENT"] });
    const cases = g.cases.filter((c) => c.family === "ENTITLEMENT");
    expect(cases).toHaveLength(1);
    const c: PlannedCase = cases[0]!;
    expect(c.request_id).toBe("paid_codes");
    expect(c.principal).toBe("bob");
    expect(c.expectation).toBe("MUST_REJECT");
    expect(c.fail_code).toBe("ENTITLEMENT_BYPASSED");
    expect(c.depends_on_baseline).toEqual(["code_use"]);
    expect(c.steps[0]!.principal).toBe("bob");
  });

  it("rejects an unknown request, an unknown principal, and a without_principals member that is not already allowed", () => {
    const bad1 = entitled({ entitlements: [{ id: "x", request: "no-such-request", without_principals: ["bob"] }] });
    expect(compileAdversaryConfig(bad1, "p", null).problems.some((p) => p.includes("unknown request"))).toBe(true);

    const bad2 = entitled({ entitlements: [{ id: "x", request: "code_use", without_principals: ["ghost"] }] });
    expect(compileAdversaryConfig(bad2, "p", null).problems.some((p) => p.includes("unknown principal"))).toBe(true);

    // carol is not in code_use's allowed_principals (["alice","bob"]): already expected to be rejected by IDENTITY, not an entitlement gap.
    const bad3 = entitled({ entitlements: [{ id: "x", request: "code_use", without_principals: ["carol"] }] });
    expect(compileAdversaryConfig(bad3, "p", null).problems.some((p) => p.includes("is not an allowed principal"))).toBe(true);
  });

  it("duplicate entitlement ids and ids colliding with other declarations are rejected", () => {
    const dup = entitled({ entitlements: [
      { id: "paid_codes", request: "code_use", without_principals: ["bob"] },
      { id: "paid_codes", request: "code_use", without_principals: ["bob"] },
    ] });
    expect(compileAdversaryConfig(dup, "p", null).problems.some((p) => p.includes("declared more than once"))).toBe(true);
  });
});
