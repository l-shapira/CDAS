import { describe, expect, it } from "vitest";
import {
  buildSelfRegistrationGroups, judgeSelfRegistration, SYNTHESIZED_IDENTITIES, type ProbeEndpoint,
} from "../src/index.js";
import type { DriverGroupResult, DriverStepResult } from "../src/driver.js";

const step = (sid: string, over: Partial<DriverStepResult> = {}): DriverStepResult =>
  ({ sid, status: 200, body: "", body_bytes: 0, truncated: false, error: null, target_exited: false, ...over });

const group = (id: string, steps: DriverStepResult[], over: Partial<DriverGroupResult> = {}): DriverGroupResult =>
  ({ id, started: true, start_log: "", restarts: 0, reset_ok: true, steps, ...over });

const SIGNUP: ProbeEndpoint = { method: "POST", path: "/api/signup", protected: false };
const PROTECTED: ProbeEndpoint = { method: "GET", path: "/api/me", protected: true };

describe("buildSelfRegistrationGroups", () => {
  it("builds nothing when no POST signup-shaped endpoint exists", () => {
    const { groups, plans } = buildSelfRegistrationGroups([{ method: "GET", path: "/api/users", protected: false }]);
    expect(groups.size).toBe(0);
    expect(plans).toEqual([]);
  });

  it("builds one group per synthesized identity against the first matching signup endpoint", () => {
    const { groups, plans } = buildSelfRegistrationGroups([SIGNUP]);
    expect(plans).toHaveLength(SYNTHESIZED_IDENTITIES.length);
    for (const identity of SYNTHESIZED_IDENTITIES) {
      const g = groups.get(`self_registration:${identity.label}`);
      expect(g).toBeDefined();
      expect(g).toHaveLength(1);
      expect(g![0]!.target).toBe(SIGNUP.path);
      expect(JSON.parse(g![0]!.body!)).toEqual({ username: identity.username, email: identity.email, password: identity.password });
    }
  });

  it("adds verify steps for every candidate token/cookie shape when a protected endpoint is given", () => {
    const { groups } = buildSelfRegistrationGroups([SIGNUP], PROTECTED);
    const g = groups.get("self_registration:attacker")!;
    expect(g.length).toBeGreaterThan(1);
    expect(g.filter((s) => s.sid.startsWith("verify_tok"))).toHaveLength(4);
    expect(g.filter((s) => s.sid.startsWith("verify_ck"))).toHaveLength(6);
    expect(g.find((s) => s.sid === "verify_tok0")!.headers.Authorization).toBe("Bearer @@CDAS_CAP:attacker_tok0@@");
  });

  it("never varies the identity literals (deterministic, not randomly generated)", () => {
    const first = buildSelfRegistrationGroups([SIGNUP]);
    const second = buildSelfRegistrationGroups([SIGNUP]);
    expect([...first.groups.entries()]).toEqual([...second.groups.entries()]);
  });
});

describe("judgeSelfRegistration", () => {
  it("reports a registered and verified identity", () => {
    const { plans } = buildSelfRegistrationGroups([SIGNUP], PROTECTED);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) =>
      group(gid, [step("register", { status: 201 }), step("verify_tok0", { status: 200 }), step("verify_tok1", { status: null, error: "CAPTURE_MISSING:x" })]));
    const { outcomes, reasons } = judgeSelfRegistration(groups, plans);
    expect(reasons).toEqual([]);
    for (const o of outcomes) { expect(o.registered).toBe(true); expect(o.verified).toBe(true); }
  });

  it("reports registered-but-unverified when no capture shape authenticated", () => {
    const { plans } = buildSelfRegistrationGroups([SIGNUP], PROTECTED);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) =>
      group(gid, [step("register", { status: 201 }), step("verify_tok0", { status: null, error: "CAPTURE_MISSING:x" })]));
    const { outcomes, reasons } = judgeSelfRegistration(groups, plans);
    expect(outcomes.every((o) => o.registered && !o.verified)).toBe(true);
    expect(reasons).toHaveLength(plans.length);
  });

  it("reports an unregistered identity when signup did not return 2xx", () => {
    const { plans } = buildSelfRegistrationGroups([SIGNUP]);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) => group(gid, [step("register", { status: 409 })]));
    const { outcomes, reasons } = judgeSelfRegistration(groups, plans);
    expect(outcomes.every((o) => !o.registered && !o.verified)).toBe(true);
    expect(reasons).toHaveLength(plans.length);
  });

  it("reports a never-started target with a reason, not a thrown error", () => {
    const { plans } = buildSelfRegistrationGroups([SIGNUP]);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) => group(gid, [], { started: false }));
    const { outcomes, reasons } = judgeSelfRegistration(groups, plans);
    expect(outcomes).toEqual([]);
    expect(reasons).toHaveLength(plans.length);
  });
});
