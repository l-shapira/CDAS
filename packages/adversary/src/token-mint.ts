import { createHmac } from "node:crypto";
import { systemClock, type Clock } from "@cdas/core";
import type { PlanStep } from "./observe.js";
import type { DriverGroupResult } from "./driver.js";
import type { ProbeEndpoint } from "./probes.js";
import { SYNTHESIZED_IDENTITIES, type SynthesizedIdentity } from "./self-registration.js";

/**
 * Stage 16c, synthesis source 3 (token minting). A repo's own, literal HS256 signing secret (`detectSigningSecret`
 * in `@cdas/repo-intel`) is enough to mint a usable session token for a synthesized identity directly, with no
 * network round trip at all: no signup, no login, just a probe of the protected endpoint carrying the minted
 * token. Clock-derived claims (with an injectable clock for deterministic tests), same "obviously synthetic, never a real credential"
 * discipline as `self-registration.ts`. The driver never surfaces the secret or the token; only pass/fail of the
 * probe below is reported.
 */

const base64url = (buf: Buffer): string => buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** The minted session is short lived; callers can inject a clock to make this deterministic in tests. */
export const TOKEN_MINT_LIFETIME_SECONDS = 3600;

/** A minimal HS256 JWT for `identity`: header `{"alg":"HS256","typ":"JWT"}`, payload with fixed, synthetic claims. */
export function mintHs256Jwt(secret: string, identity: SynthesizedIdentity, clock: Clock = systemClock): string {
  const issuedAt = Math.floor(Date.parse(clock.nowIso()) / 1000);
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) throw new Error("token mint clock returned an invalid timestamp");
  const header = base64url(Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const payload = base64url(Buffer.from(JSON.stringify({
    sub: identity.username, email: identity.email, username: identity.username, role: "user", iat: issuedAt, exp: issuedAt + TOKEN_MINT_LIFETIME_SECONDS,
  })));
  const signature = base64url(createHmac("sha256", secret).update(`${header}.${payload}`).digest());
  return `${header}.${payload}.${signature}`;
}

export interface TokenMintPlan { group: string; identity: SynthesizedIdentity; endpoint: ProbeEndpoint }

/** One probe group per synthesized identity, straight at `protectedEndpoint` with the minted token as a Bearer header: no registration, no login. */
export function buildTokenMintGroups(secret: string, protectedEndpoint: ProbeEndpoint, clock: Clock = systemClock): { groups: Map<string, PlanStep[]>; plans: TokenMintPlan[] } {
  const groups = new Map<string, PlanStep[]>();
  const plans: TokenMintPlan[] = [];
  for (const identity of SYNTHESIZED_IDENTITIES) {
    const g = `token_mint:${identity.label}`;
    const token = mintHs256Jwt(secret, identity, clock);
    groups.set(g, [{ sid: "probe", method: protectedEndpoint.method, target: protectedEndpoint.path, headers: { Authorization: `Bearer ${token}` }, body: null }]);
    plans.push({ group: g, identity, endpoint: protectedEndpoint });
  }
  return { groups, plans };
}

export interface TokenMintOutcome { identity: SynthesizedIdentity; verified: boolean; evidence: string }

/** Judges token minting: a genuine 2xx on the single probe step is `verified`; anything else is reported with the status. */
export function judgeTokenMint(allGroups: readonly DriverGroupResult[], plans: readonly TokenMintPlan[]): { outcomes: TokenMintOutcome[]; reasons: string[] } {
  const byId = new Map(allGroups.map((g) => [g.id, g]));
  const outcomes: TokenMintOutcome[] = [];
  const reasons: string[] = [];
  for (const { group: gid, identity } of plans) {
    const g = byId.get(gid);
    if (g === undefined || !g.started) { reasons.push(`${identity.label}: the token-mint target never started`); continue; }
    const probe = g.steps.find((s) => s.sid === "probe");
    const verified = probe !== undefined && probe.status !== null && probe.status >= 200 && probe.status < 300;
    outcomes.push({ identity, verified, evidence: probe === undefined ? "no response captured" : `probe returned status ${String(probe.status)}` });
    if (!verified) reasons.push(`${identity.label}: a token minted with the repo's own signing secret was not accepted by the protected endpoint`);
  }
  return { outcomes, reasons };
}
