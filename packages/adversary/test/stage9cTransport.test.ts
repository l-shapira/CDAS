import { describe, expect, it } from "vitest";
import { PROXY_SECRET, TRANSPORT_APP_CONFIG, TRANSPORT_PROXY_CONFIG, transportFixture } from "./transportFixture.js";
import {
  compileAdversaryConfig, DRIVER_SOURCE, generateCases, headersShowDefect, judge, parseHsts, previewCases, TLS_CASE_MODES,
  type AdversaryConfig, type OracleInput, type PlannedCase, type StepObservation, type TransportObservation,
} from "../src/index.js";

type Raw = Record<string, unknown>;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const withCfg = (base: unknown, patch: (c: Raw) => void): Raw => { const c = clone(base) as Raw; patch(c); return c; };
const tr = (c: Raw): Raw => c.transport as Raw;
const problems = (raw: unknown): string => compileAdversaryConfig(raw, "p", null).problems.join(" | ");
const compile = (raw: unknown): AdversaryConfig => {
  const l = compileAdversaryConfig(raw, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};
const transportCases = (raw: unknown): { cases: PlannedCase[]; skips: string[] } => {
  const g = generateCases(compile(raw), { families: ["TRANSPORT"] });
  return { cases: g.cases.filter((c) => c.family === "TRANSPORT"), skips: g.skipped.filter((s) => s.family === "TRANSPORT").map((s) => s.reason) };
};
const caseOf = (cases: PlannedCase[], id: string): PlannedCase => { const c = cases.find((x) => x.case_id === id); if (!c) throw new Error(`no case ${id}`); return c; };
const header = (h: Record<string, string>, n: string): string | undefined => Object.entries(h).find(([k]) => k.toLowerCase() === n.toLowerCase())?.[1];

describe("Stage 9c transport declarations are validated, never guessed", () => {
  it("both fixture declarations compile", () => {
    expect(problems(TRANSPORT_APP_CONFIG)).toBe("");
    expect(problems(TRANSPORT_PROXY_CONFIG)).toBe("");
  });

  it("contradictory declarations are INVALID with a reason", () => {
    const bad: [unknown, RegExp][] = [
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { (c.target as Raw).tls = false; }), /transport.tls_at 'app' needs target.tls true/],
      [withCfg(TRANSPORT_PROXY_CONFIG, (c) => { (c.target as Raw).tls = true; }), /target.tls needs transport.tls_at 'app'/],
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { tr(c).proxy = { headers: { "x-p": "1" } }; }), /transport.proxy is declared but tls_at is not 'proxy'/],
      [withCfg(TRANSPORT_PROXY_CONFIG, (c) => { (tr(c).redirect as Raw).http_port = 3999; }), /http_port applies only to tls_at 'app'/],
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { (tr(c).redirect as Raw).http_port = 3462; }), /http_port 3462 is already used/],
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { (tr(c).hsts as Raw).request = "nope"; }), /transport.hsts: unknown request 'nope'/],
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { (tr(c).session_cookies as Raw[])[0]!.set_by = "nope"; }), /unknown set_by request 'nope'/],
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { tr(c).session_cookies = [{ name: "sid", set_by: "login", secure: false, same_site: "None" }]; }), /SameSite=None requires secure/],
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { ((c.dependencies as Raw[])[0]!).tls = false; }), /dependency 'rates' must declare tls true/],
      [withCfg(TRANSPORT_APP_CONFIG, (c) => { tr(c).outbound = [{ dependency: "rates", request: "home" }]; }), /request 'home' does not declare dependency 'rates'/],
      [withCfg(TRANSPORT_PROXY_CONFIG, (c) => { tr(c).proxy = { headers: {} }; }), /at least one header/],
    ];
    for (const [raw, re] of bad) expect(problems(raw)).toMatch(re);
  });
});

describe("Stage 9c transport case generation", () => {
  it("tls_at app: HSTS, cookie, plain-HTTP redirect and four outbound certificate cases; the rest is a recorded skip", () => {
    const { cases, skips } = transportCases(TRANSPORT_APP_CONFIG);
    expect(cases.map((c) => c.case_id).sort()).toEqual([
      "TRANSPORT:home:transport:hsts", "TRANSPORT:home:transport:redirect", "TRANSPORT:login:transport:cookie:sid",
      ...TLS_CASE_MODES.map((m) => `TRANSPORT:rate:transport:outbound:rates:${m}`),
    ].sort());
    const hsts = caseOf(cases, "TRANSPORT:home:transport:hsts");
    expect(hsts).toMatchObject({ expectation: "HEADERS_SHOW", headers_show: { kind: "hsts", min_max_age: 86400, include_subdomains: true }, test_class: "SECURITY" });
    expect(hsts.steps[0]!.observe_transport).toBe(true);
    expect(header(hsts.steps[0]!.headers, "x-forwarded-proto")).toBeUndefined();
    const red = caseOf(cases, "TRANSPORT:home:transport:redirect");
    expect(red).toMatchObject({ expectation: "HEADERS_SHOW", fail_code: "HTTP_NOT_REDIRECTED", headers_show: { kind: "redirect", statuses: [301, 302, 307, 308] } });
    expect(red.steps[0]!.via_http_port).toBe(true);
    expect(caseOf(cases, "TRANSPORT:login:transport:cookie:sid").headers_show).toEqual({ kind: "cookie", name: "sid", secure: true, http_only: true, same_site: "Lax" });
    for (const m of TLS_CASE_MODES) {
      const c = caseOf(cases, `TRANSPORT:rate:transport:outbound:rates:${m}`);
      expect(c).toMatchObject({ expectation: "TLS_REFUSED", fail_code: "TLS_CERT_NOT_VALIDATED", judged: 0, control_step: 1 });
      expect(c.steps.map((s) => s.tls_stub)).toEqual([{ rates: m }, { rates: "valid" }]);
    }
    expect(skips).toEqual([
      expect.stringMatching(/^NOT_PERFORMED: tls_at 'app': the app's own certificate/),
      expect.stringMatching(/^NOT_PERFORMED: mutual TLS and signed outbound/),
      expect.stringMatching(/^NOT_APPLICABLE: untrusted X-Forwarded-Proto: tls_at 'app'/),
    ]);
  });

  it("tls_at proxy: the channel is X-Forwarded-Proto plus the declared proxy headers; the untrusted case drops them", () => {
    const { cases, skips } = transportCases(TRANSPORT_PROXY_CONFIG);
    expect(cases.map((c) => c.case_id).sort()).toEqual([
      "TRANSPORT:home:transport:hsts", "TRANSPORT:home:transport:redirect:forwarded_http", "TRANSPORT:home:transport:redirect:forwarded_https",
      "TRANSPORT:home:transport:redirect:untrusted_forwarded_proto", "TRANSPORT:login:transport:cookie:sid",
    ]);
    const h = (id: string): Record<string, string> => caseOf(cases, `TRANSPORT:home:transport:${id}`).steps[0]!.headers;
    expect([header(h("hsts"), "x-forwarded-proto"), header(h("hsts"), "x-proxy-secret")]).toEqual(["https", PROXY_SECRET]);
    expect([header(h("redirect:forwarded_http"), "x-forwarded-proto"), header(h("redirect:forwarded_http"), "x-proxy-secret")]).toEqual(["http", PROXY_SECRET]);
    expect([header(h("redirect:untrusted_forwarded_proto"), "x-forwarded-proto"), header(h("redirect:untrusted_forwarded_proto"), "x-proxy-secret")]).toEqual(["https", undefined]);
    expect(caseOf(cases, "TRANSPORT:home:transport:redirect:untrusted_forwarded_proto").fail_code).toBe("FORWARDED_PROTO_TRUSTED");
    expect(caseOf(cases, "TRANSPORT:home:transport:redirect:forwarded_https").expectation).toBe("SUCCEED");
    // every header name appears once (the override replaces the declared value case-insensitively)
    for (const c of cases) { const names = Object.keys(c.steps[0]!.headers).map((k) => k.toLowerCase()); expect(new Set(names).size).toBe(names.length); }
    expect(skips).toEqual([
      expect.stringMatching(/^NOT_PERFORMED: tls_at 'proxy': TLS termination/),
      expect.stringMatching(/^NOT_PERFORMED: mutual TLS/),
      expect.stringMatching(/^NOT_PERFORMED: outbound certificate validation: no transport.outbound/),
    ]);
  });

  it("missing declarations are NOT_PERFORMED skips, never cases", () => {
    expect(transportCases(withCfg(TRANSPORT_PROXY_CONFIG, (c) => { delete c.transport; }))).toEqual({
      cases: [], skips: [expect.stringMatching(/^NOT_PERFORMED: no transport block is declared/)],
    });
    const bare = transportCases(withCfg(TRANSPORT_PROXY_CONFIG, (c) => { c.transport = { tls_at: "proxy" }; }));
    expect(bare.cases).toEqual([]);
    expect(bare.skips.map((s) => s.split(":").slice(0, 2).join(":"))).toEqual([
      "NOT_PERFORMED: tls_at 'proxy'", "NOT_PERFORMED: mutual TLS and signed outbound requests cannot be declared yet", "NOT_PERFORMED: HSTS",
      "NOT_PERFORMED: session cookie flags", "NOT_PERFORMED: HTTP->HTTPS redirect", "NOT_PERFORMED: untrusted X-Forwarded-Proto",
      "NOT_PERFORMED: outbound certificate validation",
    ]);
    // P1: no proxy headers declared -> the untrusted case cannot be told apart
    const noHeaders = transportCases(withCfg(TRANSPORT_PROXY_CONFIG, (c) => { delete tr(c).proxy; }));
    expect(noHeaders.cases.map((c) => c.case_id)).not.toContain("TRANSPORT:home:transport:redirect:untrusted_forwarded_proto");
    expect(noHeaders.skips).toContainEqual(expect.stringMatching(/untrusted X-Forwarded-Proto: no proxy.headers are declared, .*decision P1/));
    // P2: app TLS without http_port -> no redirect case
    const noPort = transportCases(withCfg(TRANSPORT_APP_CONFIG, (c) => { delete (tr(c).redirect as Raw).http_port; }));
    expect(noPort.cases.map((c) => c.case_id)).not.toContain("TRANSPORT:home:transport:redirect");
    expect(noPort.skips).toContainEqual(expect.stringMatching(/HTTP->HTTPS redirect: tls_at 'app' without transport.redirect.http_port/));
  });

  it("the preview of the app fixture: 7 transport cases, no TLS key material and no cookie value", () => {
    const p = previewCases({ root: transportFixture("app", false), families: ["TRANSPORT"] });
    expect(p.config.status).toBe("CONFIGURED");
    expect(p.cases.filter((c) => c.family === "TRANSPORT")).toHaveLength(7);
    expect(JSON.stringify(p)).not.toMatch(/PRIVATE KEY|BEGIN CERTIFICATE|fixture-session/);
  });
});

/* ---------- the driver's transport observation (the in-container code itself, extracted from DRIVER_SOURCE) ---------- */

type ObsFn = (r: { set_cookie?: string[]; resp_h?: { hsts?: string; location?: string } }) => TransportObservation;
function driverTransportObs(): ObsFn {
  const i = DRIVER_SOURCE.indexOf("function transportObs(r)"), j = DRIVER_SOURCE.indexOf("// Declared dependencies", i);
  if (i < 0 || j < 0) throw new Error("transportObs not found in the driver");
  return new Function(`${DRIVER_SOURCE.slice(i, j)}\nreturn transportObs;`)() as ObsFn;
}

describe("Stage 9c driver: transport attributes only, never a cookie value", () => {
  const t = driverTransportObs();
  it("cookie names and flags, the Location scheme and the HSTS text", () => {
    const o = t({ set_cookie: ["sid=SECRET-VALUE; Path=/; Secure; HttpOnly; SameSite=Lax", "pref=x=y; samesite=strict", "bare=1"], resp_h: { hsts: "max-age=10", location: "https://h/p" } });
    expect(o).toEqual({ hsts: "max-age=10", location: "https", cookies: [
      { name: "sid", secure: true, http_only: true, same_site: "Lax" },
      { name: "pref", secure: false, http_only: false, same_site: "strict" },
      { name: "bare", secure: false, http_only: false, same_site: null },
    ] });
    expect(JSON.stringify(o)).not.toContain("SECRET-VALUE");
    expect(t({ resp_h: { location: "HTTP://h/" } }).location).toBe("http");
    expect(t({ resp_h: { location: "/login" } }).location).toBe("relative");
    expect(t({}).location).toBeNull();
    expect(t({ resp_h: { hsts: "x".repeat(400) } }).hsts).toHaveLength(300);
  });
});

/* ---------- oracles ---------- */

const obs = (status: number, error: string | null = null): StepObservation => ({ status: error === null ? status : null, body: "{}", body_bytes: 2, truncated: false, error, target_exited: false });
function oracle(x: Partial<OracleInput> & Pick<OracleInput, "expectation">): string {
  const i: OracleInput = {
    family: "TRANSPORT", principal: "anon", request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["anon"] },
    observation: obs(200), state_before: null, state_after: null, baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true, ...x,
  };
  const r = judge(i);
  return `${r.verdict} ${r.reasons[0]!.split(":")[0]}`;
}
const T = (x: Partial<TransportObservation>): TransportObservation => ({ hsts: null, location: null, cookies: [], ...x });

describe("Stage 9c oracles: TLS_REFUSED and HEADERS_SHOW", () => {
  it("TLS_REFUSED: a request over the bad certificate FAILs whatever was answered; the control must reach the stub", () => {
    const tl = (judged: number | null, control: number | null, o = obs(502)): string =>
      oracle({ expectation: "TLS_REFUSED", fail_code: "TLS_CERT_NOT_VALIDATED", stub_hits: { judged, control }, observation: o });
    expect(tl(0, 1)).toBe("PASS status 502; no request reached the stub over the bad certificate; the valid-certificate control reached it (1 request(s))");
    expect(tl(0, 1, obs(200))).toMatch(/^PASS/);
    expect(tl(1, 1)).toBe("FAIL TLS_CERT_NOT_VALIDATED");
    expect(tl(1, 1, obs(0, "TIMEOUT"))).toBe("FAIL TLS_CERT_NOT_VALIDATED");
    expect(tl(0, 0)).toMatch(/^INCONCLUSIVE status 502 and no request over the bad certificate, but the valid-certificate control did not reach/);
    expect(tl(0, null)).toMatch(/^INCONCLUSIVE .*control was not executed/);
    expect(tl(null, 1)).toMatch(/^INCONCLUSIVE the TLS dependency stub did not report/);
    expect(oracle({ expectation: "TLS_REFUSED", stub_hits: { judged: 1, control: 1 }, baseline_ok: false })).toMatch(/^INCONCLUSIVE/);
  });

  it("parseHsts", () => {
    expect(parseHsts("max-age=31536000; includeSubDomains; preload")).toEqual({ max_age: 31536000, include_subdomains: true });
    expect(parseHsts('MAX-AGE="60"')).toEqual({ max_age: 60, include_subdomains: false });
    expect(parseHsts("includeSubDomains")).toEqual({ max_age: null, include_subdomains: true });
  });

  it("HEADERS_SHOW: HSTS, cookie flags and redirects", () => {
    const hs = (headers_show: OracleInput["headers_show"], t: TransportObservation | null, status = 200, fail_code?: string): string =>
      oracle({ expectation: "HEADERS_SHOW", headers_show, transport: t, observation: obs(status), ...(fail_code ? { fail_code } : {}) });
    const hsts = { kind: "hsts" as const, min_max_age: 86400, include_subdomains: true };
    expect(hs(hsts, T({ hsts: "max-age=31536000; includeSubDomains" }))).toMatch(/^PASS/);
    expect(hs(hsts, T({}))).toBe("FAIL HSTS_MISSING");
    expect(hs(hsts, T({ hsts: "max-age=60; includeSubDomains" }))).toBe("FAIL HSTS_WEAK");
    expect(hs(hsts, T({ hsts: "max-age=31536000" }))).toBe("FAIL HSTS_WEAK");
    expect(hs(hsts, T({ hsts: "includeSubDomains" }))).toBe("FAIL HSTS_WEAK");
    expect(hs(hsts, T({ hsts: "max-age=31536000; includeSubDomains" }), 500)).toBe("FAIL SERVER_ERROR");
    expect(hs(hsts, null)).toMatch(/^INCONCLUSIVE status 200, but the driver reported no transport observation/);
    const ck = { kind: "cookie" as const, name: "sid", secure: true, http_only: true, same_site: "Lax" as const };
    expect(hs(ck, T({ cookies: [{ name: "sid", secure: true, http_only: true, same_site: "lax" }] }))).toMatch(/^PASS/);
    expect(hs(ck, T({ cookies: [{ name: "other", secure: true, http_only: true, same_site: "Lax" }] }))).toMatch(/^INCONCLUSIVE the response \(status 200\) did not set the declared session cookie 'sid'/);
    expect(headersShowDefect(ck, 200, T({ cookies: [{ name: "sid", secure: false, http_only: false, same_site: null }] }), undefined))
      .toEqual({ verdict: "FAIL", reason: "COOKIE_INSECURE: the session cookie 'sid' lacks Secure, HttpOnly, SameSite=Lax (got none)" });
    expect(hs({ kind: "cookie", name: "sid", secure: false, http_only: false }, T({ cookies: [{ name: "sid", secure: false, http_only: false, same_site: null }] }))).toMatch(/^PASS/);
    const rd = { kind: "redirect" as const, statuses: [301, 308] };
    expect(hs(rd, T({ location: "https" }), 308)).toBe("PASS status 308 with an https Location");
    expect(hs(rd, T({}), 200, "HTTP_NOT_REDIRECTED")).toBe("FAIL HTTP_NOT_REDIRECTED");
    expect(hs(rd, T({ location: "http" }), 301, "HTTP_NOT_REDIRECTED")).toBe("FAIL HTTP_NOT_REDIRECTED");
    expect(hs(rd, T({ location: "relative" }), 301, "HTTP_NOT_REDIRECTED")).toBe("FAIL HTTP_NOT_REDIRECTED");
    expect(hs(rd, T({ location: "https" }), 302, "FORWARDED_PROTO_TRUSTED")).toBe("FAIL FORWARDED_PROTO_TRUSTED");
    expect(hs(rd, T({}), 200, "FORWARDED_PROTO_TRUSTED")).toBe("FAIL FORWARDED_PROTO_TRUSTED");
  });
});
