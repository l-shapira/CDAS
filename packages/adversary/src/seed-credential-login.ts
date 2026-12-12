import type { PlanStep } from "./observe.js";
import type { DriverGroupResult } from "./driver.js";
import type { ProbeEndpoint } from "./probes.js";
import { SESSION_COOKIES, TOKEN_POINTERS } from "./self-registration.js";

/**
 * Stage 16c, synthesis source 4 (seed-credential discovery). A credential literally present in the repo's own
 * seed/fixture files, or a publicly documented factory default of a framework image its own `docker-compose*.yml`
 * runs (`detectSeedCredentials` in `@cdas/repo-intel`) is driven straight at the app's own login endpoint, exactly
 * the login round trip a real caller would make — no registration, no minting. Same capture/verify shape as
 * `self-registration.ts`'s `verify_*` steps, reused via the shared `TOKEN_POINTERS`/`SESSION_COOKIES` lexicon.
 */

export const SEED_LOGIN_RE = /\blogin|sign-?in\b/i;

export interface SeedCandidate { username: string; password: string; evidence: string }

export interface SeedLoginPlan { group: string; candidate: SeedCandidate }

/** One group per candidate credential: a login step capturing every candidate token/cookie shape, then a verify step per shape against `protectedEndpoint`. */
export function buildSeedCredentialGroups(
  loginEndpoint: ProbeEndpoint, protectedEndpoint: ProbeEndpoint, candidates: readonly SeedCandidate[],
): { groups: Map<string, PlanStep[]>; plans: SeedLoginPlan[] } {
  const groups = new Map<string, PlanStep[]>();
  const plans: SeedLoginPlan[] = [];
  candidates.forEach((candidate, idx) => {
    const g = `seed_credential:${String(idx)}`;
    const captures = [
      ...TOKEN_POINTERS.map((p, i) => ({ name: `seed${String(idx)}_tok${String(i)}`, pointer: p })),
      ...SESSION_COOKIES.map((c, i) => ({ name: `seed${String(idx)}_ck${String(i)}`, cookie: c })),
    ];
    const steps: PlanStep[] = [{
      sid: "login", method: loginEndpoint.method, target: loginEndpoint.path, headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: candidate.username, email: candidate.username, password: candidate.password }), captures,
    }];
    TOKEN_POINTERS.forEach((_p, i) => steps.push({
      sid: `verify_tok${String(i)}`, method: protectedEndpoint.method, target: protectedEndpoint.path,
      headers: { Authorization: `Bearer @@CDAS_CAP:seed${String(idx)}_tok${String(i)}@@` }, body: null,
    }));
    SESSION_COOKIES.forEach((cookieName, i) => steps.push({
      sid: `verify_ck${String(i)}`, method: protectedEndpoint.method, target: protectedEndpoint.path,
      headers: { Cookie: `${cookieName}=@@CDAS_CAP:seed${String(idx)}_ck${String(i)}@@` }, body: null,
    }));
    groups.set(g, steps);
    plans.push({ group: g, candidate });
  });
  return { groups, plans };
}

export interface SeedLoginOutcome { candidate: SeedCandidate; logged_in: boolean; verified: boolean; evidence: string }

/** Judges seed-credential login: 2xx on the login step is `logged_in`; a genuine, non-CAPTURE_MISSING 2xx on any verify step is `verified`. Never reports the token/cookie value. */
export function judgeSeedCredentialLogin(allGroups: readonly DriverGroupResult[], plans: readonly SeedLoginPlan[]): { outcomes: SeedLoginOutcome[]; reasons: string[] } {
  const byId = new Map(allGroups.map((g) => [g.id, g]));
  const outcomes: SeedLoginOutcome[] = [];
  const reasons: string[] = [];
  for (const { group: gid, candidate } of plans) {
    const g = byId.get(gid);
    if (g === undefined || !g.started) { reasons.push(`seed credential (${candidate.evidence}): the login target never started`); continue; }
    const login = g.steps.find((s) => s.sid === "login");
    const loggedIn = login !== undefined && login.status !== null && login.status >= 200 && login.status < 300;
    if (!loggedIn) {
      outcomes.push({ candidate, logged_in: false, verified: false, evidence: login === undefined ? "no response captured" : `login returned status ${String(login.status)}` });
      reasons.push(`seed credential (${candidate.evidence}): login did not return 2xx`);
      continue;
    }
    const verifyHit = g.steps.find((s) => s.sid.startsWith("verify_") && s.status !== null && s.status >= 200 && s.status < 300);
    outcomes.push({
      candidate, logged_in: true, verified: verifyHit !== undefined,
      evidence: verifyHit !== undefined ? `${verifyHit.sid}: status ${String(verifyHit.status)}` : "logged in (2xx); no captured token/cookie shape produced an authenticated 2xx",
    });
    if (verifyHit === undefined) reasons.push(`seed credential (${candidate.evidence}): logged in but no known token/cookie shape authenticated against the protected endpoint`);
  }
  return { outcomes, reasons };
}
