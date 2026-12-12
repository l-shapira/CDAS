import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { fixedClock } from "@cdas/core";
import { buildTokenMintGroups, judgeTokenMint, mintHs256Jwt, SYNTHESIZED_IDENTITIES, TOKEN_MINT_LIFETIME_SECONDS, type ProbeEndpoint } from "../src/index.js";
import type { DriverGroupResult, DriverStepResult } from "../src/driver.js";

const step = (sid: string, over: Partial<DriverStepResult> = {}): DriverStepResult =>
  ({ sid, status: 200, body: "", body_bytes: 0, truncated: false, error: null, target_exited: false, ...over });
const group = (id: string, steps: DriverStepResult[], over: Partial<DriverGroupResult> = {}): DriverGroupResult =>
  ({ id, started: true, start_log: "", restarts: 0, reset_ok: true, steps, ...over });

const PROTECTED: ProbeEndpoint = { method: "GET", path: "/api/me", protected: true };
const SECRET = "repo-own-signing-secret";
const TEST_CLOCK = fixedClock("2026-12-08T12:00:00.000Z");
const TEST_IAT = Math.floor(Date.parse("2026-12-08T12:00:00.000Z") / 1000);

describe("mintHs256Jwt", () => {
  it("mints a verifiable 3-part HS256 JWT with fixed, synthetic claims", () => {
    const identity = SYNTHESIZED_IDENTITIES[0]!;
    const token = mintHs256Jwt(SECRET, identity, TEST_CLOCK);
    const [header, payload, signature] = token.split(".");
    expect(header).toBeDefined();
    const headerJson = JSON.parse(Buffer.from(header!, "base64url").toString("utf8"));
    expect(headerJson).toEqual({ alg: "HS256", typ: "JWT" });
    const payloadJson = JSON.parse(Buffer.from(payload!, "base64url").toString("utf8"));
    expect(payloadJson).toEqual({ sub: identity.username, email: identity.email, username: identity.username, role: "user", iat: TEST_IAT, exp: TEST_IAT + TOKEN_MINT_LIFETIME_SECONDS });
    const expected = Buffer.from(createHmac("sha256", SECRET).update(`${header}.${payload}`).digest()).toString("base64url");
    expect(signature).toBe(expected);
  });

  it("is deterministic (same secret and identity mint the same token every time)", () => {
    const identity = SYNTHESIZED_IDENTITIES[0]!;
    expect(mintHs256Jwt(SECRET, identity, TEST_CLOCK)).toBe(mintHs256Jwt(SECRET, identity, TEST_CLOCK));
  });

  it("uses a current, injected issue time so ordinary exp validation accepts the token during its lifetime", () => {
    const identity = SYNTHESIZED_IDENTITIES[0]!;
    const [, encodedPayload] = mintHs256Jwt(SECRET, identity, TEST_CLOCK).split(".");
    const payload = JSON.parse(Buffer.from(encodedPayload!, "base64url").toString("utf8")) as { iat: number; exp: number };
    const now = Math.floor(Date.parse(TEST_CLOCK.nowIso()) / 1000);
    expect(payload.iat).toBe(now);
    expect(payload.exp).toBeGreaterThan(now);
    expect(payload.exp - now).toBe(TOKEN_MINT_LIFETIME_SECONDS);
  });

  it("a different secret mints a different signature", () => {
    const identity = SYNTHESIZED_IDENTITIES[0]!;
    const a = mintHs256Jwt(SECRET, identity, TEST_CLOCK).split(".")[2];
    const b = mintHs256Jwt("a-different-secret", identity, TEST_CLOCK).split(".")[2];
    expect(a).not.toBe(b);
  });
});

describe("buildTokenMintGroups", () => {
  it("builds one single-step probe group per synthesized identity, no registration or login step", () => {
    const { groups, plans } = buildTokenMintGroups(SECRET, PROTECTED, TEST_CLOCK);
    expect(plans).toHaveLength(SYNTHESIZED_IDENTITIES.length);
    for (const identity of SYNTHESIZED_IDENTITIES) {
      const g = groups.get(`token_mint:${identity.label}`);
      expect(g).toHaveLength(1);
      expect(g![0]!.sid).toBe("probe");
      expect(g![0]!.target).toBe(PROTECTED.path);
      expect(g![0]!.headers.Authorization).toBe(`Bearer ${mintHs256Jwt(SECRET, identity, TEST_CLOCK)}`);
    }
  });
});

describe("judgeTokenMint", () => {
  it("reports a verified identity on a genuine 2xx probe", () => {
    const { plans } = buildTokenMintGroups(SECRET, PROTECTED, TEST_CLOCK);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) => group(gid, [step("probe", { status: 200 })]));
    const { outcomes, reasons } = judgeTokenMint(groups, plans);
    expect(reasons).toEqual([]);
    expect(outcomes.every((o) => o.verified)).toBe(true);
  });

  it("reports an unverified identity when the minted token is rejected", () => {
    const { plans } = buildTokenMintGroups(SECRET, PROTECTED, TEST_CLOCK);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) => group(gid, [step("probe", { status: 401 })]));
    const { outcomes, reasons } = judgeTokenMint(groups, plans);
    expect(outcomes.every((o) => !o.verified)).toBe(true);
    expect(reasons).toHaveLength(plans.length);
  });

  it("reports a never-started target with a reason, not a thrown error", () => {
    const { plans } = buildTokenMintGroups(SECRET, PROTECTED, TEST_CLOCK);
    const groups: DriverGroupResult[] = plans.map(({ group: gid }) => group(gid, [], { started: false }));
    const { outcomes, reasons } = judgeTokenMint(groups, plans);
    expect(outcomes).toEqual([]);
    expect(reasons).toHaveLength(plans.length);
  });
});
