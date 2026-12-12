import { describe, expect, it } from "vitest";
import { buildSeedCredentialGroups, judgeSeedCredentialLogin, type ProbeEndpoint, type SeedCandidate } from "../src/index.js";
import type { DriverGroupResult, DriverStepResult } from "../src/driver.js";

const step = (sid: string, over: Partial<DriverStepResult> = {}): DriverStepResult =>
  ({ sid, status: 200, body: "", body_bytes: 0, truncated: false, error: null, target_exited: false, ...over });
const group = (id: string, steps: DriverStepResult[], over: Partial<DriverGroupResult> = {}): DriverGroupResult =>
  ({ id, started: true, start_log: "", restarts: 0, reset_ok: true, steps, ...over });

const LOGIN: ProbeEndpoint = { method: "POST", path: "/api/login", protected: false };
const PROTECTED: ProbeEndpoint = { method: "GET", path: "/api/me", protected: true };
const CANDIDATES: readonly SeedCandidate[] = [
  { username: "seed-admin@example.com", password: "SeedAdminPw1!", evidence: "seed_file scripts/seed.js:1" },
  { username: "admin", password: "admin", evidence: "framework_default docker-compose.yml:3" },
];

describe("buildSeedCredentialGroups", () => {
  it("builds one login+verify group per candidate", () => {
    const { groups, plans } = buildSeedCredentialGroups(LOGIN, PROTECTED, CANDIDATES);
    expect(plans).toHaveLength(CANDIDATES.length);
    const g0 = groups.get("seed_credential:0")!;
    expect(g0[0]!.sid).toBe("login");
    expect(g0[0]!.target).toBe(LOGIN.path);
    expect(JSON.parse(g0[0]!.body!)).toEqual({ username: CANDIDATES[0]!.username, email: CANDIDATES[0]!.username, password: CANDIDATES[0]!.password });
    expect(g0.filter((s) => s.sid.startsWith("verify_tok"))).toHaveLength(4);
    expect(g0.filter((s) => s.sid.startsWith("verify_ck"))).toHaveLength(6);
  });

  it("never leaks a candidate's password into a verify step's headers", () => {
    const { groups } = buildSeedCredentialGroups(LOGIN, PROTECTED, CANDIDATES);
    const g0 = groups.get("seed_credential:0")!;
    for (const s of g0.filter((x) => x.sid.startsWith("verify_"))) {
      expect(JSON.stringify(s.headers)).not.toContain(CANDIDATES[0]!.password);
    }
  });
});

describe("judgeSeedCredentialLogin", () => {
  it("reports a logged-in and verified candidate", () => {
    const { plans } = buildSeedCredentialGroups(LOGIN, PROTECTED, CANDIDATES);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) =>
      group(gid, [step("login", { status: 200 }), step("verify_tok0", { status: 200 })]));
    const { outcomes, reasons } = judgeSeedCredentialLogin(groups, plans);
    expect(reasons).toEqual([]);
    expect(outcomes.every((o) => o.logged_in && o.verified)).toBe(true);
  });

  it("reports logged-in-but-unverified when no capture shape authenticated", () => {
    const { plans } = buildSeedCredentialGroups(LOGIN, PROTECTED, CANDIDATES);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) =>
      group(gid, [step("login", { status: 200 }), step("verify_tok0", { status: null, error: "CAPTURE_MISSING:x" })]));
    const { outcomes, reasons } = judgeSeedCredentialLogin(groups, plans);
    expect(outcomes.every((o) => o.logged_in && !o.verified)).toBe(true);
    expect(reasons).toHaveLength(plans.length);
  });

  it("reports a failed login when the credential is rejected", () => {
    const { plans } = buildSeedCredentialGroups(LOGIN, PROTECTED, CANDIDATES);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) => group(gid, [step("login", { status: 401 })]));
    const { outcomes, reasons } = judgeSeedCredentialLogin(groups, plans);
    expect(outcomes.every((o) => !o.logged_in && !o.verified)).toBe(true);
    expect(reasons).toHaveLength(plans.length);
  });

  it("reports a never-started target with a reason, not a thrown error", () => {
    const { plans } = buildSeedCredentialGroups(LOGIN, PROTECTED, CANDIDATES);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) => group(gid, [], { started: false }));
    const { outcomes, reasons } = judgeSeedCredentialLogin(groups, plans);
    expect(outcomes).toEqual([]);
    expect(reasons).toHaveLength(plans.length);
  });
});
