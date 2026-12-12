import type { PlanStep } from "./observe.js";
import type { DriverGroupResult } from "./driver.js";
import type { ProbeEndpoint } from "./probes.js";

/**
 * Stage 16c, synthesis source 1 (self-registration). Calls the app's own sign-up endpoint found in the inventory to
 * create two synthesized identities (attacker, victim) entirely inside the no-network sandbox, against whatever
 * throwaway DB companion is wired in for this run — never a real mailbox, never a credential the user supplied.
 * Identity literals are fixed, not randomly generated, so this module stays deterministic (CDAS's determinism
 * discipline, §54 and the repo's own determinism tests).
 *
 * Any session material a successful registration yields (a bearer token in the JSON body, a session cookie) is
 * captured and consumed entirely INSIDE the driver script (`driver.ts`'s `@@CDAS_CAP:<name>@@` substitution) and
 * never surfaces in a `DriverStepResult` — the same "never a cookie value" discipline `transport.cookies` already
 * enforces for TRANSPORT. The judge below only ever reports whether verification succeeded, not the token itself.
 */

export interface SynthesizedIdentity { label: "attacker" | "victim"; username: string; email: string; password: string }

/** Fixed, deterministic, obviously-synthetic identities. Never derived from anything the user supplied. */
export const SYNTHESIZED_IDENTITIES: readonly SynthesizedIdentity[] = [
  { label: "attacker", username: "cdas-synth-attacker", email: "cdas-synth-attacker@cdas-probe.test", password: "Cdas-Synth-Attacker-Pw1!" },
  { label: "victim", username: "cdas-synth-victim", email: "cdas-synth-victim@cdas-probe.test", password: "Cdas-Synth-Victim-Pw1!" },
];

export const SELF_REGISTRATION_SIGNUP_RE = /signup|sign-up|register/i;

const registrationBody = (id: SynthesizedIdentity): string => JSON.stringify({ username: id.username, email: id.email, password: id.password });

/** Candidate JSON-body pointers and session-cookie names a sign-up response commonly carries. Evidence-only guesses: each is
 * tried as its own capture/verify step, so an untried shape simply never fires (`CAPTURE_MISSING`), never a false success. */
export const TOKEN_POINTERS: readonly string[] = ["/token", "/accessToken", "/access_token", "/jwt"];
export const SESSION_COOKIES: readonly string[] = ["session", "connect.sid", "sid", "token", "auth", "jwt"];

export interface SelfRegistrationPlan { group: string; endpoint: ProbeEndpoint; identity: SynthesizedIdentity }

/**
 * Builds one driver-plan group per synthesized identity against the first POST endpoint whose path matches the
 * signup lexicon. When `protectedEndpoint` is given (any statically protected endpoint from the inventory), each
 * group also tries every candidate token/cookie shape against it, so the judge can tell "registered" (2xx on
 * signup) apart from "registered AND the resulting session actually authenticates".
 */
export function buildSelfRegistrationGroups(
  endpoints: readonly ProbeEndpoint[], protectedEndpoint?: ProbeEndpoint,
): { groups: Map<string, PlanStep[]>; plans: SelfRegistrationPlan[] } {
  const groups = new Map<string, PlanStep[]>();
  const plans: SelfRegistrationPlan[] = [];
  const signup = endpoints.find((e) => e.method === "POST" && SELF_REGISTRATION_SIGNUP_RE.test(e.path));
  if (signup === undefined) return { groups, plans };
  for (const identity of SYNTHESIZED_IDENTITIES) {
    const g = `self_registration:${identity.label}`;
    const captures = [
      ...TOKEN_POINTERS.map((p, i) => ({ name: `${identity.label}_tok${String(i)}`, pointer: p })),
      ...SESSION_COOKIES.map((c, i) => ({ name: `${identity.label}_ck${String(i)}`, cookie: c })),
    ];
    const steps: PlanStep[] = [{
      sid: "register", method: "POST", target: signup.path, headers: { "content-type": "application/json" }, body: registrationBody(identity), captures,
    }];
    if (protectedEndpoint !== undefined) {
      TOKEN_POINTERS.forEach((_p, i) => steps.push({
        sid: `verify_tok${String(i)}`, method: protectedEndpoint.method, target: protectedEndpoint.path,
        headers: { Authorization: `Bearer @@CDAS_CAP:${identity.label}_tok${String(i)}@@` }, body: null,
      }));
      SESSION_COOKIES.forEach((cookieName, i) => steps.push({
        sid: `verify_ck${String(i)}`, method: protectedEndpoint.method, target: protectedEndpoint.path,
        headers: { Cookie: `${cookieName}=@@CDAS_CAP:${identity.label}_ck${String(i)}@@` }, body: null,
      }));
    }
    groups.set(g, steps);
    plans.push({ group: g, endpoint: signup, identity });
  }
  return { groups, plans };
}

export interface SelfRegistrationOutcome {
  identity: SynthesizedIdentity;
  registered: boolean;
  verified: boolean;
  evidence: string;
}

/** Judges self-registration: 2xx on the signup step is `registered`; a genuine, non-CAPTURE_MISSING 2xx on any verify
 * step is `verified`. Never reports a token or cookie value — only whether one worked. */
export function judgeSelfRegistration(
  allGroups: readonly DriverGroupResult[], plans: readonly SelfRegistrationPlan[],
): { outcomes: SelfRegistrationOutcome[]; reasons: string[] } {
  const byId = new Map(allGroups.map((g) => [g.id, g]));
  const outcomes: SelfRegistrationOutcome[] = [];
  const reasons: string[] = [];
  for (const { group: gid, identity } of plans) {
    const g = byId.get(gid);
    if (g === undefined || !g.started) { reasons.push(`${identity.label}: the self-registration target never started`); continue; }
    const reg = g.steps.find((s) => s.sid === "register");
    const registered = reg !== undefined && reg.status !== null && reg.status >= 200 && reg.status < 300;
    if (!registered) {
      outcomes.push({ identity, registered: false, verified: false, evidence: reg === undefined ? "no response captured" : `signup returned status ${String(reg.status)}` });
      reasons.push(`${identity.label}: signup did not return 2xx`);
      continue;
    }
    const verifyHit = g.steps.find((s) => s.sid.startsWith("verify_") && s.status !== null && s.status >= 200 && s.status < 300);
    outcomes.push({
      identity, registered: true, verified: verifyHit !== undefined,
      evidence: verifyHit !== undefined ? `${verifyHit.sid}: status ${String(verifyHit.status)}` : "registered (2xx); no captured token/cookie shape produced an authenticated 2xx",
    });
    if (verifyHit === undefined) reasons.push(`${identity.label}: registered but no known token/cookie shape authenticated against the protected endpoint`);
  }
  return { outcomes, reasons };
}
