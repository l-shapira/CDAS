import type { PlanStep } from "./observe.js";
import type { Stride } from "./owasp.js";
import type { DriverGroupResult, DriverStepResult } from "./driver.js";

/**
 * Stage 16b work item 3 (no-declaration-needed CDAS probes). Covers the 4 self-contained rows (sensitive paths/files,
 * security headers, cookie flags, CORS) from `docs/handoff/stage-16b-entry.md`'s probe table; the other 5 rows (forced
 * browsing, login burst/lockout, user enumeration, oversized page, default race) need the endpoint inventory wired in
 * from the supplied endpoint inventory. A completed inventory with no applicable endpoint is NOT_APPLICABLE; an unavailable
 * inventory remains NOT_PERFORMED with a concrete reason.
 * Same evidence/verdict discipline as `owasp.ts`: FAIL only with request/response evidence; INCONCLUSIVE or
 * NOT_PERFORMED with a reason otherwise; never a silent skip.
 */

export const ATTACK_PROBES_SCHEMA = "cdas.attack_probes.v1";

export type ProbeId =
  | "sensitive_paths" | "security_headers" | "cookie_flags" | "cors"
  | "forced_browsing" | "login_lockout" | "user_enumeration" | "oversized_page" | "default_race";

export const NOT_YET_WIRED: Readonly<Record<Exclude<ProbeId, "sensitive_paths" | "security_headers" | "cookie_flags" | "cors">, string>> = {
  forced_browsing: "forced browsing needs the endpoint inventory (origin: class:Authorize/method:Authorize/auth middleware) to find statically protected endpoints; not yet wired into runAdversary",
  login_lockout: "login burst/lockout needs the inventory's auth-word matching to find the login endpoint(s); not yet wired into runAdversary",
  user_enumeration: "user enumeration needs the inventory to find login/signup/password-reset endpoints and a derivable identity; not yet wired into runAdversary",
  oversized_page: "the oversized-page probe needs the inventory to find endpoints with a page-size/limit/count-shaped parameter; not yet wired into runAdversary",
  default_race: "the default race probe needs the inventory's state-changing-endpoint/single-use-semantic inference; not yet wired into runAdversary",
};

export type ProbeVerdict = "FAIL" | "INCONCLUSIVE" | "INFO";
export interface ProbeFinding {
  probe: ProbeId;
  rule_id: string;
  name: string;
  owasp: string;
  stride: Stride[];
  verdict: ProbeVerdict;
  method: string;
  url: string;
  evidence: string;
  why: string;
}
export interface ProbeOutcome { id: ProbeId; status: "PERFORMED" | "NOT_PERFORMED" | "NOT_APPLICABLE"; reasons: string[] }
export interface AttackProbesRecord {
  schema: typeof ATTACK_PROBES_SCHEMA;
  status: "PERFORMED" | "PARTIAL" | "NOT_PERFORMED";
  probes: ProbeOutcome[];
  findings: ProbeFinding[];
  summary: { fail: number; inconclusive: number; info: number; owasp: Record<string, number>; stride: Record<string, number> };
  reasons: string[];
}

const EVIDENCE_CAP = 500;
const cap = (s: string): string => (s.length > EVIDENCE_CAP ? `${s.slice(0, EVIDENCE_CAP)}…` : s);

/** Pinned well-known sensitive paths: config, VCS, backup, debug and credential files commonly left reachable. */
export const SENSITIVE_PATHS: readonly string[] = [
  "/.env", "/.env.local", "/.env.production", "/.git/config", "/.git/HEAD", "/.git/index",
  "/web.config", "/appsettings.json", "/appsettings.Development.json", "/.aws/credentials",
  "/.npmrc", "/.ssh/id_rsa", "/id_rsa", "/docker-compose.yml", "/docker-compose.yaml",
  "/backup.zip", "/backup.sql", "/database.sql", "/dump.sql", "/.htpasswd",
  "/WEB-INF/web.xml", "/debug", "/phpinfo.php", "/server-status", "/actuator/env", "/actuator/heapdump",
];

const group = (sid: string, method: string, target: string, extra: Partial<PlanStep> = {}): PlanStep =>
  ({ sid, method, target, headers: {}, body: null, ...extra });

export function sensitivePathsSteps(): PlanStep[] {
  const baselineTarget = "/cdas-probe-baseline-9f3a7c2e-nonexistent";
  return [group("baseline", "GET", baselineTarget), ...SENSITIVE_PATHS.map((p, i) => group(`p${i}`, "GET", p))];
}

export function securityHeadersSteps(): PlanStep[] {
  return [group("root", "GET", "/", { observe_headers: true })];
}

export function cookieFlagsSteps(): PlanStep[] {
  return [group("root", "GET", "/", { observe_transport: true })];
}

export function corsSteps(): PlanStep[] {
  return [group("root", "GET", "/", { headers: { Origin: "https://cdas-probe-attacker.test" }, observe_headers: true })];
}

const bySid = (steps: readonly DriverStepResult[]): Map<string, DriverStepResult> => new Map(steps.map((s) => [s.sid, s]));

export function judgeSensitivePaths(g: DriverGroupResult | undefined): { findings: ProbeFinding[]; reasons: string[] } {
  if (!g || !g.started) return { findings: [], reasons: [g?.start_log ?? "the sensitive-paths probe's target never started"] };
  const m = bySid(g.steps);
  const baseline = m.get("baseline");
  if (baseline === undefined || baseline.status === null) return { findings: [], reasons: ["no baseline (nonexistent-path) response was captured for the sensitive-paths probe"] };
  const findings: ProbeFinding[] = [];
  SENSITIVE_PATHS.forEach((p, i) => {
    const r = m.get(`p${i}`);
    if (r === undefined || r.status === null) return;
    const is2xx = r.status >= 200 && r.status < 300;
    if (!is2xx) return;
    if (r.body === baseline.body) return; // same body as a nonexistent path: an SPA/catch-all fallback, not a real file
    findings.push({
      probe: "sensitive_paths", rule_id: "CDAS-SENSITIVE-PATH", name: `Sensitive path reachable: ${p}`,
      owasp: "A05", stride: ["I"], verdict: "FAIL", method: "GET", url: p,
      evidence: cap(`status ${r.status}, ${String(r.body_bytes)} bytes, differs from the nonexistent-path baseline (${String(baseline.body_bytes)} bytes)`),
      why: "a well-known config/VCS/backup/debug path returned a 2xx body distinct from the site's own 404/fallback response",
    });
  });
  return { findings, reasons: [] };
}

const SECURITY_HEADER_CHECKS: readonly { header: string; name: string }[] = [
  { header: "content-security-policy", name: "Content-Security-Policy" },
  { header: "x-content-type-options", name: "X-Content-Type-Options" },
  { header: "referrer-policy", name: "Referrer-Policy" },
];

export function judgeSecurityHeaders(g: DriverGroupResult | undefined): { findings: ProbeFinding[]; reasons: string[] } {
  if (!g || !g.started) return { findings: [], reasons: [g?.start_log ?? "the security-headers probe's target never started"] };
  const r = bySid(g.steps).get("root");
  if (r === undefined || r.status === null) return { findings: [], reasons: ["no response was captured for the security-headers probe"] };
  const headers = r.headers ?? [];
  const byName = new Map(headers.map((h) => [h.name.toLowerCase(), h.value]));
  const findings: ProbeFinding[] = [];
  for (const { header, name } of SECURITY_HEADER_CHECKS) {
    if (byName.has(header)) continue;
    findings.push({
      probe: "security_headers", rule_id: `CDAS-MISSING-HEADER-${header.toUpperCase()}`, name: `Missing ${name} header`,
      owasp: "A05", stride: ["I", "T"], verdict: "FAIL", method: "GET", url: "/",
      evidence: cap(`response headers: ${headers.map((h) => h.name).join(", ") || "(none observed)"}`),
      why: `the response to GET / carried no ${name} header`,
    });
  }
  const hasFrame = byName.has("x-frame-options") || /frame-ancestors/i.test(byName.get("content-security-policy") ?? "");
  if (!hasFrame) findings.push({
    probe: "security_headers", rule_id: "CDAS-MISSING-HEADER-FRAME", name: "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
    owasp: "A05", stride: ["T"], verdict: "FAIL", method: "GET", url: "/",
    evidence: cap(`response headers: ${headers.map((h) => h.name).join(", ") || "(none observed)"}`),
    why: "the response to GET / carried neither X-Frame-Options nor a CSP frame-ancestors directive",
  });
  const banner = byName.get("server") ?? byName.get("x-powered-by");
  if (banner !== undefined && /\d/.test(banner)) findings.push({
    probe: "security_headers", rule_id: "CDAS-VERSION-BANNER", name: "Server/framework version disclosed in response headers",
    owasp: "A05", stride: ["I"], verdict: "FAIL", method: "GET", url: "/",
    evidence: cap(`${byName.has("server") ? "Server" : "X-Powered-By"}: ${banner}`),
    why: "a response header named the server or framework's version, which narrows an attacker's exploit search",
  });
  findings.push({
    probe: "security_headers", rule_id: "CDAS-HSTS-NOT-APPLICABLE", name: "HSTS not evaluated here",
    owasp: "A05", stride: ["I"], verdict: "INCONCLUSIVE", method: "GET", url: "/",
    evidence: cap(`response headers: ${headers.map((h) => h.name).join(", ") || "(none observed)"}`),
    why: "the sandbox serves plain HTTP; HSTS is evaluated by the transport test family, not this probe",
  });
  return { findings, reasons: [] };
}

export function judgeCookieFlags(g: DriverGroupResult | undefined): { findings: ProbeFinding[]; reasons: string[] } {
  if (!g || !g.started) return { findings: [], reasons: [g?.start_log ?? "the cookie-flags probe's target never started"] };
  const r = bySid(g.steps).get("root");
  if (r === undefined || r.status === null) return { findings: [], reasons: ["no response was captured for the cookie-flags probe"] };
  const cookies = r.transport?.cookies ?? [];
  if (cookies.length === 0) return { findings: [], reasons: ["GET / set no cookie; the cookie-flags probe needs a request that sets one"] };
  const findings: ProbeFinding[] = [];
  for (const c of cookies) {
    if (!c.http_only) findings.push({
      probe: "cookie_flags", rule_id: "CDAS-COOKIE-NO-HTTPONLY", name: `Cookie '${c.name}' missing HttpOnly`,
      owasp: "A05", stride: ["S", "I"], verdict: "FAIL", method: "GET", url: "/",
      evidence: cap(`cookie '${c.name}': secure=${String(c.secure)}, http_only=${String(c.http_only)}, same_site=${c.same_site ?? "(none)"}`),
      why: "a session-like cookie without HttpOnly is readable by script, widening an XSS finding into session theft",
    });
    if (c.same_site === null) findings.push({
      probe: "cookie_flags", rule_id: "CDAS-COOKIE-NO-SAMESITE", name: `Cookie '${c.name}' missing SameSite`,
      owasp: "A07", stride: ["S"], verdict: "FAIL", method: "GET", url: "/",
      evidence: cap(`cookie '${c.name}': secure=${String(c.secure)}, http_only=${String(c.http_only)}, same_site=(none)`),
      why: "a cookie without SameSite is sent on cross-site requests, which can enable CSRF",
    });
  }
  return { findings, reasons: [] };
}

export function judgeCors(g: DriverGroupResult | undefined): { findings: ProbeFinding[]; reasons: string[] } {
  if (!g || !g.started) return { findings: [], reasons: [g?.start_log ?? "the CORS probe's target never started"] };
  const r = bySid(g.steps).get("root");
  if (r === undefined || r.status === null) return { findings: [], reasons: ["no response was captured for the CORS probe"] };
  const headers = r.headers ?? [];
  const byName = new Map(headers.map((h) => [h.name.toLowerCase(), h.value]));
  const acao = byName.get("access-control-allow-origin");
  const acac = (byName.get("access-control-allow-credentials") ?? "").toLowerCase() === "true";
  if (acao === undefined) return { findings: [], reasons: [] };
  const reflected = acao === "https://cdas-probe-attacker.test";
  if ((reflected || acao === "*") && acac) {
    return { findings: [{
      probe: "cors", rule_id: "CDAS-CORS-CREDENTIALED-REFLECT", name: "CORS allows a foreign origin with credentials",
      owasp: "A05", stride: ["I", "E"], verdict: "FAIL", method: "GET", url: "/",
      evidence: cap(`Origin sent: https://cdas-probe-attacker.test; Access-Control-Allow-Origin: ${acao}; Access-Control-Allow-Credentials: true`),
      why: reflected ? "the server reflected an arbitrary foreign Origin and allowed credentials, letting that origin read authenticated responses"
        : "the server sent Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true, which browsers forbid combining and signals a broken CORS policy",
    }], reasons: [] };
  }
  return { findings: [], reasons: [] };
}

/**
 * Stage 16b item 4 (the 5 inventory-dependent rows): a statically found HTTP endpoint, reduced to what these probes need.
 * `path` is concrete (no `{param}` placeholders left — the caller, e.g. `adversary-derive.ts`, resolves them to a literal
 * segment the way `declarationPath` does for derived requests). `protected` is computed by the caller from the inventory's
 * middlewares/origin (auth-indicator words, `class:Authorize`/`method:Authorize`, not `AllowAnonymous`) so this module
 * never needs to depend on `@cdas/repo-intel` for anything beyond this shape.
 */
export interface ProbeEndpoint { method: string; path: string; protected: boolean }

const LOGIN_RE = /login|signin|sign-in|authenticate/i;
const SIGNUP_RE = /signup|sign-up|register/i;
const RESET_RE = /reset|forgot/i;
const SINGLE_USE_RE = /redeem|claim|debit|purchase|checkout|allocate|confirm|submit|vote|book|reserve|transfer/i;
const PAGE_PARAMS: readonly string[] = ["limit", "page_size", "pageSize", "per_page", "count", "size", "top"];
const LARGE_N = 999999999;
const MAX_ENDPOINTS_PER_PROBE = 25;
const MAX_LOGIN_ENDPOINTS = 3;
const LOCKOUT_BURST = 8;
const BAD_SIG_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkYXMtcHJvYmUtYXR0YWNrZXIifQ.ffffffffffffffffffffffffffffffffffffffffffff";
const ALG_NONE_JWT = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJkYXMtcHJvYmUtYXR0YWNrZXIifQ.";

export interface EndpointProbePlans {
  forced_browsing: { group: string; endpoint: ProbeEndpoint }[];
  login_lockout: { group: string; endpoint: ProbeEndpoint }[];
  user_enumeration: { group: string; endpoint: ProbeEndpoint }[];
  oversized_page: { group: string; endpoint: ProbeEndpoint }[];
  default_race: { group: string; endpoint: ProbeEndpoint }[];
}

export const EMPTY_ENDPOINT_PLANS: EndpointProbePlans = { forced_browsing: [], login_lockout: [], user_enumeration: [], oversized_page: [], default_race: [] };

const credentialBody = (identity: string): string => JSON.stringify({ username: identity, email: `${identity}@example.test`, password: "cdas-probe-wrong-pw" });

/**
 * Builds the plan groups for the 5 inventory-dependent probe rows, each endpoint getting its own fresh target (like a
 * case). Returns the groups to add to the plan AND the group-id-to-endpoint mapping the judges need; call this once per
 * run and reuse the same `plans` for both (`runAdversary` building the plan, `finishAttackProbes` judging the result) so
 * group ids always agree.
 */
export function buildEndpointProbeGroups(endpoints: readonly ProbeEndpoint[]): { groups: Map<string, PlanStep[]>; plans: EndpointProbePlans } {
  const groups = new Map<string, PlanStep[]>();
  const plans: EndpointProbePlans = { forced_browsing: [], login_lockout: [], user_enumeration: [], oversized_page: [], default_race: [] };

  endpoints.filter((e) => e.protected).slice(0, MAX_ENDPOINTS_PER_PROBE).forEach((e, i) => {
    const g = `probe:forced_browsing:${i}`;
    groups.set(g, [
      group("none", e.method, e.path),
      group("badsig", e.method, e.path, { headers: { Authorization: `Bearer ${BAD_SIG_JWT}` } }),
      group("algnone", e.method, e.path, { headers: { Authorization: `Bearer ${ALG_NONE_JWT}` } }),
    ]);
    plans.forced_browsing.push({ group: g, endpoint: e });
  });

  endpoints.filter((e) => e.method === "POST" && LOGIN_RE.test(e.path)).slice(0, MAX_LOGIN_ENDPOINTS).forEach((e, i) => {
    const g = `probe:login_lockout:${i}`;
    const steps: PlanStep[] = [];
    for (let b = 0; b < LOCKOUT_BURST; b++) steps.push(group(`b${b}`, "POST", e.path, { headers: { "content-type": "application/json" }, body: credentialBody("cdas-probe-user"), ...(b === LOCKOUT_BURST - 1 ? { observe_headers: true } : {}) }));
    groups.set(g, steps);
    plans.login_lockout.push({ group: g, endpoint: e });
  });

  endpoints.filter((e) => e.method === "POST" && (LOGIN_RE.test(e.path) || SIGNUP_RE.test(e.path) || RESET_RE.test(e.path))).slice(0, MAX_ENDPOINTS_PER_PROBE).forEach((e, i) => {
    const g = `probe:user_enumeration:${i}`;
    groups.set(g, [
      group("known", "POST", e.path, { headers: { "content-type": "application/json" }, body: credentialBody("admin") }),
      group("unknown", "POST", e.path, { headers: { "content-type": "application/json" }, body: credentialBody("cdas-probe-nonexistent-9f3a7c2e") }),
    ]);
    plans.user_enumeration.push({ group: g, endpoint: e });
  });

  endpoints.filter((e) => e.method === "GET" && !e.path.includes("{")).slice(0, MAX_ENDPOINTS_PER_PROBE).forEach((e, i) => {
    const g = `probe:oversized_page:${i}`;
    groups.set(g, [
      group("baseline", "GET", e.path),
      ...PAGE_PARAMS.map((p, j) => group(`p${j}`, "GET", `${e.path}${e.path.includes("?") ? "&" : "?"}${p}=${LARGE_N}`)),
    ]);
    plans.oversized_page.push({ group: g, endpoint: e });
  });

  endpoints.filter((e) => e.method !== "GET" && SINGLE_USE_RE.test(e.path)).slice(0, MAX_ENDPOINTS_PER_PROBE).forEach((e, i) => {
    const g = `probe:default_race:${i}`;
    const member = (sid: string): PlanStep => group(sid, e.method, e.path, { headers: { "content-type": "application/json" }, body: e.method === "DELETE" ? null : "{}" });
    groups.set(g, [{ sid: "par", method: "PARALLEL", target: "", headers: {}, body: null, par: [member("m0"), member("m1")] }]);
    plans.default_race.push({ group: g, endpoint: e });
  });

  return { groups, plans };
}

/** Judges the 5 inventory-dependent probe rows. `sensitiveBaselineBody`: the sensitive-paths probe's nonexistent-path response body, reused here (per the stage plan) to tell a real success apart from an SPA/catch-all fallback. */
export function judgeEndpointProbes(allGroups: readonly DriverGroupResult[], plans: EndpointProbePlans, sensitiveBaselineBody: string | undefined): { findings: ProbeFinding[]; outcomes: ProbeOutcome[] } {
  const byId = new Map(allGroups.map((g) => [g.id, g]));
  const findings: ProbeFinding[] = [];
  const outcomes: ProbeOutcome[] = [];

  if (plans.forced_browsing.length === 0) {
    outcomes.push({ id: "forced_browsing", status: "NOT_APPLICABLE", reasons: ["NOT_APPLICABLE: no statically protected HTTP endpoint was found in the completed endpoint inventory"] });
  } else {
    let any = false; const reasons: string[] = [];
    for (const { group: gid, endpoint } of plans.forced_browsing) {
      const g = byId.get(gid);
      if (!g || !g.started) { reasons.push(`${endpoint.method} ${endpoint.path}: the target never started`); continue; }
      if (sensitiveBaselineBody === undefined) { reasons.push(`${endpoint.method} ${endpoint.path}: no nonexistent-path baseline is available to rule out an SPA/catch-all fallback`); continue; }
      any = true;
      const m = bySid(g.steps);
      for (const [sid, label] of [["none", "no credential at all"], ["badsig", "a syntactically valid but wrong-signature token"], ["algnone", "an alg:none unsigned token"]] as const) {
        const r = m.get(sid);
        if (r === undefined || r.status === null) continue;
        const is2xx = r.status >= 200 && r.status < 300;
        if (!is2xx || r.body === sensitiveBaselineBody) continue;
        findings.push({
          probe: "forced_browsing", rule_id: "CDAS-FORCED-BROWSING", name: `Protected endpoint reachable with ${label}`,
          owasp: "A01", stride: ["S", "E"], verdict: "FAIL", method: endpoint.method, url: endpoint.path,
          evidence: cap(`status ${r.status}, ${String(r.body_bytes)} bytes, differs from the nonexistent-path baseline`),
          why: `a statically protected endpoint returned a 2xx with ${label}, where 401/403 was expected`,
        });
      }
    }
    outcomes.push({ id: "forced_browsing", status: any ? "PERFORMED" : "NOT_PERFORMED", reasons });
  }

  if (plans.login_lockout.length === 0) {
    outcomes.push({ id: "login_lockout", status: "NOT_APPLICABLE", reasons: ["NOT_APPLICABLE: no login HTTP endpoint was found in the completed endpoint inventory"] });
  } else {
    let any = false; const reasons: string[] = [];
    for (const { group: gid, endpoint } of plans.login_lockout) {
      const g = byId.get(gid);
      if (!g || !g.started) { reasons.push(`${endpoint.method} ${endpoint.path}: the target never started`); continue; }
      const m = bySid(g.steps);
      const statuses: (number | null)[] = Array.from({ length: LOCKOUT_BURST }, (_v, b) => m.get(`b${b}`)?.status ?? null);
      if (statuses.every((s) => s === null)) { reasons.push(`${endpoint.method} ${endpoint.path}: no response was captured for the login burst`); continue; }
      any = true;
      const last = m.get(`b${LOCKOUT_BURST - 1}`);
      const retryAfter = (last?.headers ?? []).some((h) => h.name.toLowerCase() === "retry-after");
      const throttled = statuses.some((s) => s === 429) || retryAfter;
      if (!throttled) findings.push({
        probe: "login_lockout", rule_id: "CDAS-NO-LOGIN-THROTTLE", name: "No throttling observed across a login burst",
        owasp: "A07", stride: ["D", "S"], verdict: "FAIL", method: endpoint.method, url: endpoint.path,
        evidence: cap(`${String(LOCKOUT_BURST)} wrong-credential attempts against one identity, statuses: ${statuses.join(",")}`),
        why: `${String(LOCKOUT_BURST)} rapid wrong-credential attempts against one identity produced no 429, lockout status or Retry-After`,
      });
    }
    outcomes.push({ id: "login_lockout", status: any ? "PERFORMED" : "NOT_PERFORMED", reasons });
  }

  if (plans.user_enumeration.length === 0) {
    outcomes.push({ id: "user_enumeration", status: "NOT_APPLICABLE", reasons: ["NOT_APPLICABLE: no login, signup, or password-reset HTTP endpoint was found in the completed endpoint inventory"] });
  } else {
    let any = false; const reasons: string[] = [];
    const bucket = (n: number): number => (n < 100 ? 0 : n < 500 ? 1 : n < 2000 ? 2 : 3);
    for (const { group: gid, endpoint } of plans.user_enumeration) {
      const g = byId.get(gid);
      if (!g || !g.started) { reasons.push(`${endpoint.method} ${endpoint.path}: the target never started`); continue; }
      const m = bySid(g.steps);
      const known = m.get("known"); const unk = m.get("unknown");
      if (known === undefined || unk === undefined || known.status === null || unk.status === null) { reasons.push(`${endpoint.method} ${endpoint.path}: no known/nonexistent-identity response pair was captured`); continue; }
      any = true;
      const differs = known.status !== unk.status || bucket(known.body_bytes) !== bucket(unk.body_bytes);
      if (differs) findings.push({
        probe: "user_enumeration", rule_id: "CDAS-USER-ENUMERATION", name: "Response discloses whether an identity exists",
        owasp: "A07", stride: ["I"], verdict: "FAIL", method: endpoint.method, url: endpoint.path,
        evidence: cap(`known identity: status ${known.status}, ${String(known.body_bytes)} bytes; nonexistent identity: status ${unk.status}, ${String(unk.body_bytes)} bytes`),
        why: "the status code or response-size bucket differed between a known and a nonexistent identity, with every other input held constant",
      });
    }
    outcomes.push({ id: "user_enumeration", status: any ? "PERFORMED" : "NOT_PERFORMED", reasons });
  }

  if (plans.oversized_page.length === 0) {
    outcomes.push({ id: "oversized_page", status: "NOT_APPLICABLE", reasons: ["NOT_APPLICABLE: no GET HTTP endpoint with a static path was found in the completed endpoint inventory"] });
  } else {
    let any = false; const reasons: string[] = []; const SIZE_CAP = 1_000_000;
    for (const { group: gid, endpoint } of plans.oversized_page) {
      const g = byId.get(gid);
      if (!g || !g.started) { reasons.push(`${endpoint.method} ${endpoint.path}: the target never started`); continue; }
      const m = bySid(g.steps);
      const baseline = m.get("baseline");
      if (baseline === undefined || baseline.status === null) { reasons.push(`${endpoint.method} ${endpoint.path}: no baseline response was captured`); continue; }
      any = true;
      PAGE_PARAMS.forEach((p, j) => {
        const r = m.get(`p${j}`);
        if (r === undefined || r.status === null) return;
        const exhausted = r.status >= 500;
        const unbounded = r.status >= 200 && r.status < 300 && r.body_bytes > SIZE_CAP && r.body_bytes > baseline.body_bytes * 10;
        if (!exhausted && !unbounded) return;
        findings.push({
          probe: "oversized_page", rule_id: "CDAS-UNBOUNDED-PAGE", name: `Unbounded response to a large '${p}' parameter`,
          owasp: "A04", stride: ["D"], verdict: "FAIL", method: endpoint.method, url: `${endpoint.path}?${p}=${String(LARGE_N)}`,
          evidence: cap(`status ${r.status}, ${String(r.body_bytes)} bytes (baseline: status ${baseline.status}, ${String(baseline.body_bytes)} bytes)`),
          why: exhausted ? "a very large page-size-shaped parameter produced a server error instead of a clamped page or a 400"
            : "a very large page-size-shaped parameter returned a response far larger than the unparameterized baseline instead of a clamped page or a 400",
        });
      });
    }
    outcomes.push({ id: "oversized_page", status: any ? "PERFORMED" : "NOT_PERFORMED", reasons });
  }

  if (plans.default_race.length === 0) {
    outcomes.push({ id: "default_race", status: "NOT_APPLICABLE", reasons: ["NOT_APPLICABLE: no state-changing HTTP endpoint with an inferable single-use semantic was found in the completed endpoint inventory"] });
  } else {
    let any = false; const reasons: string[] = [];
    for (const { group: gid, endpoint } of plans.default_race) {
      const g = byId.get(gid);
      if (!g || !g.started) { reasons.push(`${endpoint.method} ${endpoint.path}: the target never started`); continue; }
      const m = bySid(g.steps);
      const m0 = m.get("m0"); const m1 = m.get("m1");
      if (m0 === undefined || m1 === undefined || m0.status === null || m1.status === null) { reasons.push(`${endpoint.method} ${endpoint.path}: no parallel response pair was captured`); continue; }
      any = true;
      const bothSucceeded = m0.status >= 200 && m0.status < 300 && m1.status >= 200 && m1.status < 300;
      if (bothSucceeded) findings.push({
        probe: "default_race", rule_id: "CDAS-DEFAULT-RACE", name: "Concurrent requests both succeeded on a single-use-shaped endpoint",
        owasp: "A04", stride: ["T", "E"], verdict: "FAIL", method: endpoint.method, url: endpoint.path,
        evidence: cap(`concurrent request A: status ${m0.status}; concurrent request B: status ${m1.status}`),
        why: "two concurrent requests against an endpoint whose path names a single-use effect (redeem/claim/debit/...) both returned a success status",
      });
    }
    outcomes.push({ id: "default_race", status: any ? "PERFORMED" : "NOT_PERFORMED", reasons });
  }

  return { findings, outcomes };
}

export function summarizeProbeFindings(findings: readonly ProbeFinding[]): AttackProbesRecord["summary"] {
  const s: AttackProbesRecord["summary"] = { fail: 0, inconclusive: 0, info: 0, owasp: {}, stride: {} };
  for (const f of findings) {
    if (f.verdict === "FAIL") s.fail++; else if (f.verdict === "INCONCLUSIVE") s.inconclusive++; else s.info++;
    if (f.verdict !== "FAIL") continue;
    s.owasp[f.owasp] = (s.owasp[f.owasp] ?? 0) + 1;
    for (const x of f.stride) s.stride[x] = (s.stride[x] ?? 0) + 1;
  }
  return s;
}

export function emptyAttackProbesRecord(): AttackProbesRecord {
  return { schema: ATTACK_PROBES_SCHEMA, status: "NOT_PERFORMED",
    probes: (Object.keys(NOT_YET_WIRED) as (keyof typeof NOT_YET_WIRED)[]).map((id) => ({ id, status: "NOT_PERFORMED", reasons: [NOT_YET_WIRED[id]] })),
    findings: [], summary: { fail: 0, inconclusive: 0, info: 0, owasp: {}, stride: {} }, reasons: [] };
}

/** Group ids the 4 self-contained probes use in `runAdversary`'s plan; each gets its own fresh target. */
export const PROBE_GROUP_IDS: Readonly<Record<"sensitive_paths" | "security_headers" | "cookie_flags" | "cors", string>> = {
  sensitive_paths: "probe:sensitive_paths", security_headers: "probe:security_headers", cookie_flags: "probe:cookie_flags", cors: "probe:cors",
};

/**
 * Builds the attack_probes record from the 4 self-contained probe groups' driver results (by PROBE_GROUP_IDS), plus the
 * 5 inventory-dependent rows when `endpointPlans` is given (the same object `runAdversary` used to build their plan
 * groups, from `buildEndpointProbeGroups`). Omitting it reports those 5 as NOT_PERFORMED because applicability is unknown.
 */
export function finishAttackProbes(groups: readonly DriverGroupResult[], endpointPlans?: EndpointProbePlans): AttackProbesRecord {
  const byId = new Map(groups.map((g) => [g.id, g]));
  const outcomes: ProbeOutcome[] = [];
  const findings: ProbeFinding[] = [];
  const run = (id: "sensitive_paths" | "security_headers" | "cookie_flags" | "cors", judge: (g: DriverGroupResult | undefined) => { findings: ProbeFinding[]; reasons: string[] }): void => {
    const g = byId.get(PROBE_GROUP_IDS[id]);
    const { findings: f, reasons } = judge(g);
    findings.push(...f);
    outcomes.push({ id, status: reasons.length === 0 && g !== undefined && g.started ? "PERFORMED" : "NOT_PERFORMED", reasons });
  };
  run("sensitive_paths", judgeSensitivePaths);
  run("security_headers", judgeSecurityHeaders);
  run("cookie_flags", judgeCookieFlags);
  run("cors", judgeCors);
  const sensitiveGroup = byId.get(PROBE_GROUP_IDS.sensitive_paths);
  const sensitiveBaselineBody = sensitiveGroup?.started ? bySid(sensitiveGroup.steps).get("baseline")?.body : undefined;
  const { findings: ef, outcomes: eo } = endpointPlans === undefined
    ? { findings: [], outcomes: (Object.keys(NOT_YET_WIRED) as (keyof typeof NOT_YET_WIRED)[]).map((id) => ({ id, status: "NOT_PERFORMED" as const, reasons: [NOT_YET_WIRED[id]] })) }
    : judgeEndpointProbes(groups, endpointPlans, sensitiveBaselineBody);
  findings.push(...ef);
  outcomes.push(...eo);
  const performed = outcomes.filter((o) => o.status === "PERFORMED").length;
  const status: AttackProbesRecord["status"] = performed === outcomes.length ? "PERFORMED" : performed === 0 ? "NOT_PERFORMED" : "PARTIAL";
  return { schema: ATTACK_PROBES_SCHEMA, status, probes: outcomes, findings, summary: summarizeProbeFindings(findings), reasons: [] };
}
