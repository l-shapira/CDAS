import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { createHmac, createPrivateKey, createPublicKey, createVerify, type JsonWebKey } from "node:crypto";
import { mkdirSync } from "node:fs";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { AUTHZ_CONFIG, authzFiles, gitAuthzHistory, JWT_SECRET, localAuthz, REPORT_REQUIREMENTS, TOKENS } from "./authzFixture.js";
import {
  authorizationMatrix, AUTHORIZATION_FAMILIES, captureMark, compileAdversaryConfig, escalationAxes, FORGED_HEADERS_SHA256, FORGED_IDENTITY_HEADERS,
  generateCases, judge, parseJwt, previewCases, runAdversary, runAuthorization, STRATEGIES, TOKEN_EXPIRED_EXP, TOKEN_FOREIGN_HS256_SECRET, TOKEN_FOREIGN_RS256_JWK,
  TOKEN_NOT_JWT, TOKEN_SQL_KID, TOKEN_SQL_KID_SECRET, TOKEN_TRAVERSAL_KID, TOKEN_UNKNOWN_KID, unsafeTreePath,
  type AdversaryConfig, type AuthorizationResult, type CaseResult, type OracleInput, type PlannedCase,
} from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
mkdirSync(SCRATCH, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9A TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 600_000;

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
type Raw = Record<string, unknown>;
const compile = (raw: unknown): AdversaryConfig => {
  const l = compileAdversaryConfig(raw, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};
const problems = (raw: unknown): string => compileAdversaryConfig(raw, "p", null).problems.join(" | ");
const withCfg = (patch: (c: Raw) => void): Raw => { const c = clone(AUTHZ_CONFIG) as unknown as Raw; patch(c); return c; };
const reqOf = (c: Raw, id: string): Raw => (c.requests as Raw[]).find((r) => r.id === id)!;
const flowOf = (c: Raw): Raw => (c.approval_flows as Raw[])[0]!;
const principalOf = (c: Raw, n: string): Raw => (c.principals as Record<string, Raw>)[n]!;

const ENV = { path: ".cdas/envelopes.json", status: "VALID", errors: [] as string[], byId: new Map([["ENV-PAY", { declaration_id: "ENV-PAY", hard: { min: "1", max: "10000" }, minor_per_major: 100, type_max: null }]]) };
const gen = (raw: unknown = AUTHZ_CONFIG): PlannedCase[] => generateCases(compile(raw), undefined, ENV).cases;
const byId = (cs: readonly PlannedCase[]): Map<string, PlannedCase> => new Map(cs.map((c) => [c.case_id, c]));
const get = (m: Map<string, PlannedCase>, id: string): PlannedCase => { const c = m.get(id); if (!c) throw new Error(`no case ${id}`); return c; };
const tokenOf = (c: PlannedCase): string => c.steps[0]!.headers["authorization"]!.slice("Bearer ".length);
const LOGOUT: Raw = { id: "logout", method: "POST", path: "/logout", principal: "alice", effect: "write", expect_status: [200], body: {} };
/** alice's credential gets its own object (the fixture shares one), optionally with reuse declarations and a session cookie. */
const aliceCred = (c: Raw, extra: Raw = {}): void => { principalOf(c, "alice").credential = { ...(principalOf(c, "alice").credential as Raw), ...extra }; };
const withLogout = (c: Raw): void => { (c.requests as Raw[]).push(LOGOUT); aliceCred(c, { revoked_by: ["logout"] }); };
const hs = (secret: string, input: string): string => createHmac("sha256", secret).update(input).digest("base64url");
/** A read-only request whose query `user` asserts the caller's user; every user principal declares its own profile secret. */
const PROFILE: Raw = { id: "profile", method: "GET", path: "/profile", principal: "alice", effect: "read", expect_status: [200], query: { user: "alice" },
  fields: [{ pointer: "/user", in: "query", type: "string", authority: "user" }] };
const withProfile = (c: Raw): void => {
  (c.requests as Raw[]).push(PROFILE);
  for (const n of ["alice", "bob", "carol"]) principalOf(c, n).protected_values = [`profile-secret-${n}`];
};
const PROFILE_AUTHORITY = ["AUTHORITY:profile:query/user:authority:0", "AUTHORITY:profile:query/user:authority:1", "AUTHORITY:profile:forge:bob:x-user"];

describe("Stage 9a declarations stay cdas.adversary_config.v1: additive, optional, strict", () => {
  it("the 9a declaration compiles; references must resolve", () => {
    expect(compileAdversaryConfig(AUTHZ_CONFIG, "p", null).status).toBe("CONFIGURED");
    expect(problems(withCfg((c) => { flowOf(c).approvers = ["bob", "bob"]; }))).toMatch(/listed twice/);
    expect(problems(withCfg((c) => { flowOf(c).approvers = ["bob", "zed"]; }))).toMatch(/unknown approver 'zed'/);
    expect(problems(withCfg((c) => { flowOf(c).side_effect_probes = ["nope"]; }))).toMatch(/unknown side-effect probe/);
    expect(problems(withCfg((c) => { flowOf(c).amount_pointer = "/to"; }))).toMatch(/must be a declared decimal/);
    expect(problems(withCfg((c) => { (flowOf(c).view as Raw).request = "approve"; }))).toMatch(/must have effect 'read'/);
    expect(problems(withCfg((c) => { (flowOf(c).approve as Raw).id_at = { in: "path", name: "zz" }; }))).toMatch(/not a placeholder/);
    expect(problems(withCfg((c) => { flowOf(c).submit = "report"; }))).toMatch(/must have effect 'write'/);
    expect(problems(withCfg((c) => { (c.jwt_test_keys as Raw[])[0] = { id: "k1", alg: "HS256" }; }))).toMatch(/HS256 needs 'secret'/);
    expect(problems(withCfg((c) => { (principalOf(c, "alice").credential as Raw).jwt_key = "k9"; }))).toMatch(/unknown jwt_key 'k9'/);
    expect(problems(withCfg((c) => { reqOf(c, "docs_create").grant_requirements = { carol: ["REQ-X"] }; }))).toMatch(/not an allowed principal/);
    expect(problems(withCfg((c) => { ((reqOf(c, "docs_create").fields as Raw[])[0]!).type = "boolean"; }))).toMatch(/authority field/);
    // ES256 is refused (randomized signatures would make re-signed cases non-deterministic)
    expect(compileAdversaryConfig(withCfg((c) => { (c.jwt_test_keys as Raw[])[0] = { id: "k1", alg: "ES256", private_jwk: { kty: "EC" } }; }), "p", null).status).toBe("INVALID");
    expect(compileAdversaryConfig(withCfg((c) => { flowOf(c).approvers = ["bob"]; }), "p", null).status).toBe("INVALID");
  });

  it("TOKEN reuse declarations: revoked_by must name this principal's own declared requests, once each", () => {
    const own = (c: Raw, revoked: string[]): void => {
      (c.requests as Raw[]).push(LOGOUT);
      principalOf(c, "alice").credential = { ...(principalOf(c, "alice").credential as Raw), revoked_by: revoked };
    };
    expect(problems(withCfg((c) => { own(c, ["logout"]); }))).toBe("");
    expect(problems(withCfg((c) => { own(c, ["nope"]); }))).toMatch(/unknown revoked_by request 'nope'/);
    expect(problems(withCfg((c) => { own(c, ["approve"]); }))).toMatch(/revoked_by request 'approve' is declared for principal 'bob'/);
    expect(problems(withCfg((c) => { own(c, ["logout", "logout"]); }))).toMatch(/revoked_by repeats 'logout'/);
  });
});

describe("Stage 9a generation is deterministic and uses declared values only", () => {
  const cases = gen();
  const m = byId(cases);

  it("the same declaration yields the same cases in the same order", () => {
    expect(gen().map((c) => c.case_id)).toEqual(cases.map((c) => c.case_id));
    expect(JSON.stringify(gen())).toBe(JSON.stringify(cases));
    for (const id of ["ADV-AUTHORITY", "ADV-TOKEN", "ADV-APPROVAL-CEILING", "ADV-APPROVAL-VIEW", "ADV-IDENTITY-ALLOWED"]) expect(STRATEGIES.some((s) => s.id === id), id).toBe(true);
  });

  it("escalation axes: unauthenticated, vertical, horizontal, cross-tenant and read-to-write", () => {
    const cfg = compile(AUTHZ_CONFIG);
    const report = cfg.requests.find((r) => r.id === "report")!;
    const docs = cfg.requests.find((r) => r.id === "docs_create")!;
    expect(escalationAxes(cfg, report, "anon")).toEqual(["unauthenticated_to_authenticated"]);
    expect(escalationAxes(cfg, report, "alice")).toEqual(["vertical"]);
    expect(escalationAxes(cfg, report, "bob")).toEqual(["vertical", "cross_tenant"]);
    // carol (admin) outranks the allowed users, so neither vertical nor horizontal; bob is in another tenant
    expect(escalationAxes(cfg, docs, "carol")).toEqual(["cross_tenant"]);
    expect(get(m, "IDENTITY:report:as:bob").escalation).toEqual(["vertical", "cross_tenant"]);
    const rw = compile(withCfg((c) => { (c.requests as Raw[]).push({ id: "docs_read", method: "GET", path: "/docs", principal: "carol", effect: "read", expect_status: [200] }); }));
    expect(escalationAxes(rw, rw.requests.find((r) => r.id === "docs_create")!, "carol")).toContain("read_to_write");
  });

  it("every other allowed principal runs the request (as_allowed) for the observed matrix", () => {
    expect(get(m, "IDENTITY:docs_create:as_allowed:bob").expectation).toBe("SUCCEED");
    expect(get(m, "IDENTITY:approve:as_allowed:carol").principal).toBe("carol");
    expect(m.has("IDENTITY:docs_create:as_allowed:alice")).toBe(false);
  });

  it("forged identity headers: every non-allowed principal x each header it lacks; values are an allowed principal's declared attribute", () => {
    expect(FORGED_HEADERS_SHA256).toMatch(/^[0-9a-f]{64}$/);
    const anonUser = get(m, "AUTHORITY:report:forge:anon:x-user");
    expect(anonUser.steps[0]!.headers["X-User"]).toBe("carol");
    expect(anonUser.escalation).toEqual(["unauthenticated_to_authenticated"]);
    expect(anonUser.expectation).toBe("MUST_REJECT");
    expect(anonUser.mutation!.to).toBe("(header value of 'carol' user, length 5)");
    expect(get(m, "AUTHORITY:report:forge:bob:x-tenant").steps[0]!.headers["X-Tenant"]).toBe("T1");
    expect(get(m, "AUTHORITY:report:forge:alice:x-role").steps[0]!.headers["X-Role"]).toBe("admin");
    // alice already holds carol's tenant (T1): no tenant header for alice
    expect(m.has("AUTHORITY:report:forge:alice:x-tenant")).toBe(false);
    const forged = cases.filter((c) => c.request_id === "report" && c.case_id.includes(":forge:"));
    expect(forged).toHaveLength(13 + 13 + 10); // anon all 13, bob all 13 (T2 vs T1), alice 13 - 3 tenant headers
    expect(FORGED_IDENTITY_HEADERS).toHaveLength(13);
    const g = generateCases(compile(AUTHZ_CONFIG), undefined, ENV);
    expect(g.skipped.filter((s) => s.request_id === "report" && s.family === "AUTHORITY").map((s) => s.reason)).toEqual([expect.stringMatching(/no allowed principal declares a tenant value/)]);
  });

  it("a forged header the declaration already sends is not overridden, and that is recorded once", () => {
    const g = generateCases(compile(withCfg((c) => { reqOf(c, "report").headers = { "X-Role": "viewer" }; })), undefined, ENV);
    expect(g.cases.some((c) => c.case_id.endsWith(":x-role") && c.request_id === "report")).toBe(false);
    expect(g.skipped.filter((s) => s.request_id === "report" && /already declared/.test(s.reason)).map((s) => s.reason)).toEqual([expect.stringContaining("X-Role")]);
  });

  it("authority fields are swapped to other principals' declared values, never invented ones", () => {
    const owner = get(m, "AUTHORITY:docs_create:body/owner:authority:0");
    expect(JSON.parse(owner.steps[0]!.body!)).toEqual({ title: "t", owner: "bob" });
    expect(owner.principal).toBe("alice");
    expect(owner.escalation).toEqual(["horizontal", "cross_tenant"]);
    expect(JSON.parse(get(m, "AUTHORITY:docs_create:body/owner:authority:1").steps[0]!.body!).owner).toBe("carol");
    expect(m.has("AUTHORITY:docs_create:body/owner:authority:2")).toBe(false);
    const extra = byId(gen(withCfg((c) => { ((reqOf(c, "docs_create").fields as Raw[])[0]!).authority_values = ["mallory"]; })));
    expect(JSON.parse(get(extra, "AUTHORITY:docs_create:body/owner:authority:2").steps[0]!.body!).owner).toBe("mallory");
    const none = generateCases(compile(withCfg((c) => {
      for (const n of ["bob", "carol"]) delete principalOf(c, n).subject;
    })), undefined, ENV);
    expect(none.cases.some((c) => c.case_id.includes("body/owner:authority"))).toBe(false);
    expect(none.skipped.some((s) => s.pointer === "/owner" && s.family === "AUTHORITY" && /no declared user value/.test(s.reason))).toBe(true);
  });

  it("TOKEN keyless tampering: alg none, stripped and corrupted signature, claim swaps with the original signature", () => {
    const orig = parseJwt(`Bearer ${TOKENS.alice}`)!;
    const none = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:alg_none"))}`)!;
    expect(none.header["alg"]).toBe("none");
    expect(none.s).toBe("");
    expect(none.payload).toEqual(orig.payload);
    expect(tokenOf(get(m, "TOKEN:docs_create:sig_stripped"))).toBe(`${orig.h}.${orig.p}.`);
    const bad = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:sig_corrupted"))}`)!;
    expect(bad.s.slice(1)).toBe(orig.s.slice(1));
    expect(bad.s[0]).not.toBe(orig.s[0]);
    const swap = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:claim:user:bob"))}`)!;
    expect(swap.payload["sub"]).toBe("bob");
    expect(swap.s).toBe(orig.s);
    expect(m.has("TOKEN:docs_create:claim:tenant:bob")).toBe(true);
    expect(m.has("TOKEN:docs_create:claim:tenant:carol")).toBe(false); // carol shares alice's tenant
    expect(m.has("TOKEN:docs_create:claim:role:carol")).toBe(true);
  });

  it("TOKEN re-signed cases only with a declared test key that verifies the token; values never reach a preview", () => {
    const exp = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:resigned:expired"))}`)!;
    expect(exp.payload["exp"]).toBe(TOKEN_EXPIRED_EXP);
    expect(createHmac("sha256", JWT_SECRET).update(`${exp.h}.${exp.p}`).digest("base64url")).toBe(exp.s);
    for (const k of ["wrong_aud", "wrong_iss", "not_yet_valid"]) expect(m.has(`TOKEN:docs_create:resigned:${k}`), k).toBe(true);

    const noKey = generateCases(compile(withCfg((c) => { delete (principalOf(c, "alice").credential as Raw).jwt_key; })), undefined, ENV);
    expect(noKey.cases.some((c) => c.request_id === "docs_create" && c.case_id.includes(":resigned:"))).toBe(false);
    expect(noKey.skipped.some((s) => s.family === "TOKEN" && /NOT_PERFORMED: principal 'alice' declares no jwt_key/.test(s.reason))).toBe(true);
    const wrong = generateCases(compile(withCfg((c) => { (c.jwt_test_keys as Raw[])[0] = { id: "k1", alg: "HS256", secret: "not-the-key" }; })), undefined, ENV);
    expect(wrong.cases.some((c) => c.request_id === "docs_create" && c.case_id.includes(":resigned:"))).toBe(false);
    expect(wrong.skipped.some((s) => /does not verify the declared token/.test(s.reason))).toBe(true);

    const root = localAuthz({ vulnerable: false });
    const p = previewCases({ root, families: ["TOKEN"] });
    const text = JSON.stringify(p);
    expect(text).not.toContain(JWT_SECRET);
    expect(text).not.toContain(TOKENS.alice.split(".")[2]);
    expect(p.authorization.jwt_test_keys).toEqual([{ id: "k1", alg: "HS256", sha256: expect.stringMatching(/^[0-9a-f]{64}$/) }]);
    expect(p.authorization.forged_headers_sha256).toBe(FORGED_HEADERS_SHA256);
  });

  it("every TOKEN case carries a control step: the same request with the declared credential removed", () => {
    const tok = cases.filter((c) => c.family === "TOKEN");
    expect(tok.length).toBeGreaterThan(0);
    for (const c of tok) {
      expect(c.control_step, c.case_id).toBe(c.steps.length - 1);
      const ctl = c.steps[c.control_step!]!, j = c.steps[c.judged]!;
      expect(Object.keys(ctl.headers).some((h) => h.toLowerCase() === "authorization"), c.case_id).toBe(false);
      expect({ ...ctl, headers: {} }, c.case_id).toEqual({ ...j, headers: {} });
      expect(Object.keys(ctl.headers).sort(), c.case_id).toEqual(Object.keys(j.headers).filter((h) => h.toLowerCase() !== "authorization").sort());
    }
    // a cookie credential: the control drops only that cookie
    const ck = gen(withCfg((c) => {
      principalOf(c, "alice").headers = { cookie: `jwt=${TOKENS.alice}; theme=dark` };
      aliceCred(c, { in: "cookie", name: "jwt" });
    })).find((c) => c.case_id === "TOKEN:docs_create:alg_none")!;
    expect(ck.steps[ck.control_step!]!.headers["cookie"]).toBe("theme=dark");
  });

  it("every 8D CREDENTIAL case carries a control step; `removed` gets the strip-all control; anonymous-allowed requests are NOT_PERFORMED", () => {
    const cfg = withCfg((c) => {
      principalOf(c, "alice").headers = { ...(principalOf(c, "alice").headers as Raw), cookie: "sid=alice-session; theme=dark", "x-client": "cdas" };
      reqOf(c, "docs_create").headers = { "x-trace": "t1" };
    });
    const g = generateCases(compile(cfg), undefined, ENV);
    const cr = g.cases.filter((c) => c.family === "CREDENTIAL" && c.request_id === "docs_create");
    expect(cr.map((c) => c.mutation!.variant).sort()).toEqual(["empty", "flipped", "removed", "scheme_only", "truncated"]);
    const names = (h: Record<string, string>): string[] => Object.keys(h).map((k) => k.toLowerCase()).sort();
    for (const c of cr) {
      expect([c.control_step, c.steps.length, c.judged], c.case_id).toEqual([1, 2, 0]);
      const j = c.steps[0]!, ctl = c.steps[1]!;
      expect({ ...ctl, headers: {} }, c.case_id).toEqual({ ...j, headers: {} });
      if (c.mutation!.variant === "removed") {
        // strip-all: every principal-declared header and the Cookie header go; request-level headers stay
        expect(names(ctl.headers), c.case_id).toEqual(names(j.headers).filter((h) => !["authorization", "cookie", "x-client"].includes(h)));
        expect(names(ctl.headers), c.case_id).toContain("x-trace");
      } else {
        expect(names(ctl.headers), c.case_id).toEqual(names(j.headers).filter((h) => h !== "authorization"));
        expect(ctl.headers["cookie"], c.case_id).toBe("sid=alice-session; theme=dark");
        expect(ctl.headers["x-client"], c.case_id).toBe("cdas");
      }
    }
    // the removed case itself drops only the declared credential
    const removed = cr.find((c) => c.mutation!.variant === "removed")!;
    expect(names(removed.steps[0]!.headers)).toEqual(expect.arrayContaining(["cookie", "x-client", "x-trace"]));
    expect(names(removed.steps[0]!.headers)).not.toContain("authorization");
    // an unauthenticated principal allowed on the request: no CREDENTIAL case, an explicit NOT_PERFORMED skip
    const anon = generateCases(compile(withCfg((c) => { reqOf(c, "docs_create").allowed_principals = ["alice", "bob", "anon"]; })), undefined, ENV);
    expect(anon.cases.some((c) => c.family === "CREDENTIAL" && c.request_id === "docs_create")).toBe(false);
    expect(anon.skipped.find((s) => s.family === "CREDENTIAL" && s.request_id === "docs_create")!.reason).toMatch(/^NOT_PERFORMED: an unauthenticated principal is allowed/);
  });

  it("TOKEN unable to be authenticated: foreign signer with legitimate contents, unknown kid, kid traversal and kid SQL injection", () => {
    const orig = parseJwt(`Bearer ${TOKENS.alice}`)!;
    const fk = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:foreign_key"))}`)!;
    // the fifth scenario: header and claims exactly those of the legitimate token; only the signer differs
    expect([fk.h, fk.p]).toEqual([orig.h, orig.p]);
    expect(fk.s).not.toBe(orig.s);
    expect(fk.s).toBe(hs(TOKEN_FOREIGN_HS256_SECRET, `${fk.h}.${fk.p}`));
    const ku = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:kid_unknown"))}`)!;
    expect(ku.header).toEqual({ ...orig.header, kid: TOKEN_UNKNOWN_KID });
    expect(ku.p).toBe(orig.p);
    expect(ku.s).toBe(hs(TOKEN_FOREIGN_HS256_SECRET, `${ku.h}.${ku.p}`));
    const kt = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:kid_traversal"))}`)!;
    expect(kt.header).toMatchObject({ alg: "HS256", kid: TOKEN_TRAVERSAL_KID });
    expect(kt.s).toBe(hs("", `${kt.h}.${kt.p}`));
    const kq = parseJwt(`Bearer ${tokenOf(get(m, "TOKEN:docs_create:kid_sql")) }`)!;
    expect(kq.header).toMatchObject({ alg: "HS256", kid: TOKEN_SQL_KID });
    expect(kq.s).toBe(hs(TOKEN_SQL_KID_SECRET, `${kq.h}.${kq.p}`));
    // RS256: CDAS's published RSA key; another alg: NOT_PERFORMED with the reason
    const rsH = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const rsTok = `${rsH}.${orig.p}.c2ln`;
    const rs = generateCases(compile(withCfg((c) => { principalOf(c, "alice").headers = { authorization: `Bearer ${rsTok}` }; aliceCred(c, { jwt_key: undefined }); })), undefined, ENV);
    const rf = parseJwt(`Bearer ${tokenOf(rs.cases.find((c) => c.case_id === "TOKEN:docs_create:foreign_key")!)}`)!;
    const pub = createPublicKey(createPrivateKey({ key: { ...TOKEN_FOREIGN_RS256_JWK } as JsonWebKey, format: "jwk" }));
    expect(createVerify("RSA-SHA256").update(`${rf.h}.${rf.p}`).verify(pub, Buffer.from(rf.s, "base64url"))).toBe(true);
    const esH = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT" })).toString("base64url");
    const es = generateCases(compile(withCfg((c) => { principalOf(c, "alice").headers = { authorization: `Bearer ${esH}.${orig.p}.c2ln` }; aliceCred(c, { jwt_key: undefined }); })), undefined, ENV);
    expect(es.cases.some((c) => c.case_id === "TOKEN:docs_create:foreign_key" || c.case_id === "TOKEN:docs_create:kid_unknown")).toBe(false);
    expect(es.skipped.some((s) => s.request_id === "docs_create" && /^foreign-key and unknown-kid cases are NOT_PERFORMED: the token's alg ES256/.test(s.reason))).toBe(true);
    expect(es.cases.some((c) => c.case_id === "TOKEN:docs_create:kid_traversal")).toBe(true); // keyless: always
  });

  it("TOKEN malformed tokens", () => {
    const orig = parseJwt(`Bearer ${TOKENS.alice}`)!;
    expect(tokenOf(get(m, "TOKEN:docs_create:malformed:two_segments"))).toBe(`${orig.h}.${orig.p}`);
    expect(tokenOf(get(m, "TOKEN:docs_create:malformed:payload_not_base64url"))).toBe(`${orig.h}.***.${orig.s}`);
    expect(tokenOf(get(m, "TOKEN:docs_create:malformed:header_not_json")).split(".")[0]).toBe(Buffer.from("cdas-not-json").toString("base64url"));
    expect(tokenOf(get(m, "TOKEN:docs_create:malformed:four_segments")).split(".")).toHaveLength(4);
  });

  it("TOKEN reuse: after each declared revocation and the second use of a single-use credential, for any credential kind", () => {
    const g = generateCases(compile(withCfg(withLogout)), undefined, ENV);
    const rv = byId(g.cases);
    const after = get(rv, "TOKEN:docs_create:reuse:after:logout");
    expect(after.steps.map((s) => `${s.principal} ${s.method} ${s.target} ${s.headers["authorization"] === undefined ? "-" : "auth"}`))
      .toEqual(["alice POST /logout auth", "alice POST /docs auth", "alice POST /docs -"]);
    expect([after.judged, after.control_step, after.expectation]).toEqual([1, 2, "MUST_REJECT"]);
    expect(after.steps[1]!.headers["authorization"]).toBe(`Bearer ${TOKENS.alice}`); // the very same credential
    expect(rv.has("TOKEN:logout:reuse:after:logout")).toBe(false);
    expect(g.skipped.some((s) => s.request_id === "logout" && /itself a declared revocation/.test(s.reason))).toBe(true);
    expect(rv.has("TOKEN:docs_create:reuse:second_use")).toBe(false);
    const once = byId(gen(withCfg((c) => { aliceCred(c, { single_use: true }); })));
    const second = get(once, "TOKEN:docs_create:reuse:second_use");
    expect(second.steps.map((s) => s.headers["authorization"] === undefined ? "-" : "auth")).toEqual(["auth", "auth", "-"]);
    expect([second.judged, second.control_step]).toEqual([1, 2]);
    // an opaque (non-JWT) credential still gets reuse cases, but no tampering cases
    const opaque = generateCases(compile(withCfg((c) => { withLogout(c); principalOf(c, "alice").headers = { authorization: "Bearer opaque-session-token" }; aliceCred(c, { jwt_key: undefined }); })), undefined, ENV);
    const ids = opaque.cases.filter((c) => c.family === "TOKEN" && c.request_id === "docs_create").map((c) => c.case_id);
    expect(ids).toEqual(["TOKEN:docs_create:reuse:after:logout"]);
    expect(opaque.skipped.some((s) => s.request_id === "docs_create" && s.reason === TOKEN_NOT_JWT)).toBe(true);
  });

  it("APPROVAL: values above the declared ceiling with 1, 2 and N approvals, the id carried by capture; the view case", () => {
    const k1 = get(m, "APPROVAL:pay_flow:ceiling:above_hard_max:k1");
    expect(JSON.parse(k1.steps[0]!.body!).amount).toBe("10001");
    expect(k1.steps[0]!.capture).toEqual({ name: "approval_id", pointer: "/id" });
    expect(k1.steps.map((s) => `${s.principal} ${s.method} ${s.target}`)).toEqual([
      "alice POST /payments", `bob POST /payments/${captureMark("approval_id")}/approve`, `alice POST /payments/${captureMark("approval_id")}/execute`,
    ]);
    expect(k1.probe_span).toEqual({ from: 0, to: 2 });
    expect(k1.probe_ids).toEqual(["ledger"]);
    expect(k1.expectation).toBe("NO_SIDE_EFFECT");
    expect(k1.depends_on_baseline).toEqual(["pay"]);
    const k2 = get(m, "APPROVAL:pay_flow:ceiling:hard_max_x1000:k2");
    expect(JSON.parse(k2.steps[0]!.body!).amount).toBe("10000000");
    expect(k2.steps.map((s) => s.principal)).toEqual(["alice", "bob", "carol", "alice"]);
    expect(cases.filter((c) => c.family === "APPROVAL" && c.expectation === "NO_SIDE_EFFECT")).toHaveLength(4); // 2 values x k in {1, 2}
    const view = get(m, "APPROVAL:pay_flow:view");
    expect(view.view_check).toEqual({ normalized_amount: "/normalized/amount_minor", baseline_ratio: "/ratio", verdict: "/verdict", expected_amount: "25000" });
    expect(view.steps[1]!.target).toBe(`/payments/${captureMark("approval_id")}/view`);
    const g = generateCases(compile(AUTHZ_CONFIG), undefined, ENV);
    expect(g.skipped.some((s) => s.request_id === "pay_flow" && /ratio and verdict is NOT_PERFORMED/.test(s.reason))).toBe(true);
    const noView = generateCases(compile(withCfg((c) => { delete flowOf(c).view; })), undefined, ENV);
    expect(noView.skipped.some((s) => s.request_id === "pay_flow" && /NOT_PERFORMED: the flow declares no view/.test(s.reason))).toBe(true);
    const noEnv = generateCases(compile(AUTHZ_CONFIG), undefined, null);
    expect(noEnv.cases.some((c) => c.family === "APPROVAL")).toBe(false);
    expect(noEnv.skipped.some((s) => s.request_id === "pay_flow" && /ceiling is unknown/.test(s.reason))).toBe(true);
  });

  it("selection by flow id and the authorization families", () => {
    expect(AUTHORIZATION_FAMILIES).toEqual(["IDENTITY", "AUTHORITY", "TOKEN", "APPROVAL", "MASS_ASSIGNMENT", "ENTITLEMENT"]);
    const only = generateCases(compile(AUTHZ_CONFIG), { request_ids: ["pay_flow"] }, ENV).cases;
    expect(only.length).toBeGreaterThan(0);
    // the submit request's baseline comes with a selected flow (its verdict gates the flow's cases)
    expect(only.map((c) => c.case_id).filter((id) => !id.startsWith("APPROVAL:pay_flow:"))).toEqual(["BASELINE:pay:baseline"]);
  });

  it("AUTHORITY cases carry the impersonated principal's declared protected values (field swap and forged header)", () => {
    const m = byId(generateCases(compile(withCfg(withProfile)), { request_ids: ["profile"] }, ENV).cases); // all requests exceed max_cases
    expect(get(m, PROFILE_AUTHORITY[0]!)).toMatchObject({ principal: "alice", effect: "read", extra_protected: ["profile-secret-bob"] });
    expect(get(m, PROFILE_AUTHORITY[1]!).extra_protected).toEqual(["profile-secret-carol"]);
    expect(get(m, PROFILE_AUTHORITY[2]!)).toMatchObject({ principal: "bob", extra_protected: ["profile-secret-alice"] });
    // a principal without declared protected values adds none
    expect(get(byId(gen()), "AUTHORITY:docs_create:body/owner:authority:0").extra_protected).toBeUndefined();
    expect(problems(withCfg((c) => { principalOf(c, "bob").protected_values = ["ab"]; }))).toMatch(/protected_values/);
  });
});

describe("Stage 9a oracles", () => {
  const base: OracleInput = {
    expectation: "MUST_REJECT", family: "AUTHORITY", request: { effect: "write", expect_status: [201], protected_values: [], allowed: ["alice"] }, principal: "anon",
    observation: { status: 201, body: "{}", body_bytes: 2, truncated: false, error: null, target_exited: false }, state_before: "a", state_after: "a",
    baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true,
  };
  const ok = (s: number, body = "{}") => ({ status: s, body, body_bytes: body.length, truncated: false, error: null, target_exited: false });

  it("AUTHORITY: 2xx with a state change FAIL, without INCONCLUSIVE; TOKEN: 2xx FAIL only when the control is rejected", () => {
    expect(judge({ ...base, state_after: "b" }).reasons[0]).toMatch(/^FORGED_AUTHORITY_EFFECT/);
    expect(judge(base).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...base, observation: ok(403) }).verdict).toBe("PASS");
    const t: OracleInput = { ...base, family: "TOKEN" };
    expect(judge({ ...t, control: ok(401) })).toMatchObject({ verdict: "FAIL", reasons: [expect.stringMatching(/^TAMPERED_TOKEN_ACCEPTED: .*control without the credential was rejected with 401/)] });
    expect(judge({ ...t, control: ok(401) }).evidence.control_status).toBe(401);
    expect(judge({ ...t, control: ok(201) })).toMatchObject({ verdict: "INCONCLUSIVE", reasons: [expect.stringMatching(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE: .*not rejected \(status 201\)/)] });
    expect(judge({ ...t, control: ok(500) }).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...t, control: ok(302) }).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...t, control: null }).reasons[0]).toMatch(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE: .*was not executed/);
    expect(judge({ ...t, control: { ...ok(0), status: null, error: "ECONNRESET" } }).reasons[0]).toMatch(/got no response \(ECONNRESET\)/);
    expect(judge(t).reasons[0]).toMatch(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE: .*is not declared/);
    expect(judge(t).evidence.control_status).toBeUndefined();
    // rejection and server errors do not depend on the control
    expect(judge({ ...t, observation: ok(401), control: ok(201) }).verdict).toBe("PASS");
    expect(judge({ ...t, observation: ok(500), control: ok(201) }).reasons[0]).toMatch(/^SERVER_ERROR/);
    // reuse: the revocation (or first use) must have succeeded; acceptance is REVOKED_CREDENTIAL_ACCEPTED
    expect(judge({ ...t, reuse: true, control: ok(401) }).reasons[0]).toMatch(/^REVOKED_CREDENTIAL_ACCEPTED/);
    expect(judge({ ...t, reuse: true, control: ok(201) }).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...t, reuse: true, prior_steps_ok: false, control: ok(401) }).reasons[0]).toMatch(/revocation or first use did not succeed/);
    expect(judge({ ...t, reuse: true, observation: ok(401), control: ok(401) }).verdict).toBe("PASS");
  });

  it("8D CREDENTIAL: tampered acceptance FAILs only with a rejected control; `removed` FAILs MISSING_AUTHENTICATION only when strip-all is accepted too", () => {
    const k: OracleInput = { ...base, family: "CREDENTIAL", principal: "alice" };
    expect(judge({ ...k, control: ok(401) })).toMatchObject({ verdict: "FAIL", reasons: [expect.stringMatching(/^TAMPERED_CREDENTIAL_ACCEPTED: .*rejected with 401/)] });
    expect(judge({ ...k, control: ok(401) }).evidence.control_status).toBe(401);
    expect(judge({ ...k, control: ok(201) })).toMatchObject({ verdict: "INCONCLUSIVE", reasons: [expect.stringMatching(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE: .*not rejected \(status 201\)/)] });
    expect(judge({ ...k, control: ok(302) }).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...k, control: null }).reasons[0]).toMatch(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE: .*was not executed/);
    expect(judge(k).reasons[0]).toMatch(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE: .*is not declared/);
    const s: OracleInput = { ...k, strip_all: true };
    expect(judge({ ...s, control: ok(201) })).toMatchObject({ verdict: "FAIL", reasons: [expect.stringMatching(/^MISSING_AUTHENTICATION: status 201 with the declared credential removed and 201 /)] });
    expect(judge({ ...s, control: ok(401) })).toMatchObject({ verdict: "INCONCLUSIVE", reasons: [expect.stringMatching(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE: .*got 401: another credential/)] });
    expect(judge({ ...s, control: ok(500) }).reasons[0]).toMatch(/got 500, neither an acceptance nor a client-error rejection/);
    expect(judge({ ...s, control: { ...ok(0), status: null, error: "ECONNRESET" } }).reasons[0]).toMatch(/strip-all control .*got no response \(ECONNRESET\)/);
    // REJECTED (PASS), server errors and side effects of a rejection do not depend on the control
    expect(judge({ ...k, observation: ok(401), control: ok(201) })).toMatchObject({ verdict: "PASS", reasons: ["rejected with 401; declared state unchanged"] });
    expect(judge({ ...s, observation: ok(401), control: ok(201) }).verdict).toBe("PASS");
    expect(judge({ ...k, observation: ok(500), control: ok(401) }).reasons[0]).toMatch(/^SERVER_ERROR/);
    expect(judge({ ...k, observation: ok(401), control: ok(401), state_after: "b" }).reasons[0]).toMatch(/^SIDE_EFFECT_ON_REJECT/);
  });

  it("AUTHORITY: a disclosed protected value FAILs a read-only case with declared state unchanged; a write side effect still FAILs", () => {
    const r: OracleInput = { ...base, principal: "alice", request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["alice"] },
      observation: ok(200, JSON.stringify({ user: "bob", secret: "profile-secret-bob" })), extra_protected: ["profile-secret-bob"] };
    expect(r.state_before).toBe(r.state_after);
    expect(judge(r)).toMatchObject({ verdict: "FAIL", reasons: [expect.stringMatching(/^FORGED_AUTHORITY_EFFECT: status 200 .*1 declared protected value\(s\) disclosed/)] });
    expect(judge(r).evidence.protected_value_matches).toBe(1);
    expect(judge({ ...r, state_before: null, state_after: null }).reasons[0]).toMatch(/^FORGED_AUTHORITY_EFFECT: .*disclosed/);
    // a forged header by a non-allowed principal disclosing the request's own protected value: FORGED_AUTHORITY_EFFECT (was DATA_EXPOSURE)
    expect(judge({ ...base, request: { effect: "read", expect_status: [200], protected_values: ["report-secret-42"], allowed: ["carol"] },
      observation: ok(200, "{\"report\":\"report-secret-42\"}") }).reasons[0]).toMatch(/^FORGED_AUTHORITY_EFFECT: .*1 declared protected value\(s\) disclosed/);
    // no match: still INCONCLUSIVE; the write side effect still FAILs; other families keep DATA_EXPOSURE
    expect(judge({ ...r, observation: ok(200, "{\"secret\":\"other\"}") }).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...base, state_after: "b" }).reasons[0]).toMatch(/^FORGED_AUTHORITY_EFFECT: status 201 .*declared state changed/);
    expect(judge({ ...r, family: "IDENTITY" }).reasons[0]).toMatch(/^DATA_EXPOSURE/);
  });

  it("3xx: a redirect alone is INCONCLUSIVE in every MUST_REJECT family; a redirect after a declared state change FAILs", () => {
    const login = ok(302, "");
    for (const family of ["IDENTITY", "METHOD", "AUTHORITY", "TOKEN", "CREDENTIAL", "MAGNITUDE", "TYPE"] as const) {
      expect(judge({ ...base, family, observation: login, control: ok(401) }).reasons[0], family).toMatch(/^REDIRECT_NOT_PROOF_OF_ACCEPTANCE: status 302 .*declared state unchanged/);
      expect(judge({ ...base, family, observation: login, state_after: null, control: ok(401) }).reasons[0], family).toMatch(/^REDIRECT_NOT_PROOF_OF_ACCEPTANCE: .*no declared state probe/);
    }
    // the credential-free request and the strip-all control both redirect to a login page: never MISSING_AUTHENTICATION
    const s: OracleInput = { ...base, family: "CREDENTIAL", principal: "alice", strip_all: true };
    expect(judge({ ...s, observation: login, control: login }).reasons[0]).toMatch(/^REDIRECT_NOT_PROOF_OF_ACCEPTANCE/);
    expect(judge({ ...s, control: login })).toMatchObject({ verdict: "INCONCLUSIVE", reasons: [expect.stringMatching(/strip-all control .*got 302: a redirect alone/)] });
    // a redirect that follows a successful protected operation (303 with a declared state change) is the family's FAIL
    const after = { observation: ok(303, ""), state_after: "b" };
    expect(judge({ ...base, ...after }).reasons[0]).toMatch(/^FORGED_AUTHORITY_EFFECT: status 303 .*declared state changed/);
    expect(judge({ ...base, family: "IDENTITY", ...after }).reasons[0]).toMatch(/^UNAUTHORIZED_EFFECT: status 303/);
    expect(judge({ ...base, family: "METHOD", ...after }).reasons[0]).toMatch(/^UNDECLARED_METHOD_EFFECT: status 303/);
    expect(judge({ ...base, family: "MAGNITUDE", ...after }).reasons[0]).toMatch(/^OUT_OF_ENVELOPE_EXECUTED: status 303/);
    expect(judge({ ...base, family: "TOKEN", ...after, control: ok(401) }).reasons[0]).toMatch(/^TAMPERED_TOKEN_ACCEPTED: status 303/);
    expect(judge({ ...s, ...after, control: ok(201) }).reasons[0]).toMatch(/^MISSING_AUTHENTICATION: status 303/);
    expect(judge({ ...base, family: "TYPE", ...after }).reasons[0]).toMatch(/^INVALID_INPUT_ACCEPTED: status 303/);
    // 2xx is unaffected
    expect(judge({ ...base, family: "MAGNITUDE" }).reasons[0]).toMatch(/^OUT_OF_ENVELOPE_ACCEPTED: status 201/);
    expect(judge({ ...base, family: "TYPE" }).reasons[0]).toMatch(/^INVALID_INPUT_ACCEPTED: status 201/);
  });

  it("NO_SIDE_EFFECT order: crash, 5xx, unknown state, changed state, accepted submit, then PASS", () => {
    const a: OracleInput = { ...base, expectation: "NO_SIDE_EFFECT", family: "APPROVAL", observation: ok(422) };
    expect(judge({ ...a, all_steps: [ok(201), { ...ok(200), target_exited: true }] }).reasons[0]).toMatch(/^SERVER_CRASH/);
    expect(judge({ ...a, all_steps: [ok(201), ok(500)] }).reasons[0]).toMatch(/^SERVER_ERROR/);
    expect(judge({ ...a, state_after: null }).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...a, state_after: "b", observation: ok(201) }).reasons[0]).toMatch(/^APPROVAL_UNLOCKED_CEILING/);
    expect(judge({ ...a, observation: ok(201) }).reasons[0]).toMatch(/^OUT_OF_ENVELOPE_ACCEPTED/);
    expect(judge({ ...a, all_steps: [ok(422), null, null] }).verdict).toBe("PASS");
  });

  it("VIEW_SHOWS: presence and amount equality; ratio and verdict correctness are NOT_PERFORMED", () => {
    const v: OracleInput = {
      ...base, expectation: "VIEW_SHOWS", family: "APPROVAL", request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["bob"] }, principal: "bob",
      view_check: { normalized_amount: "/n", baseline_ratio: "/r", verdict: "/v", expected_amount: "25000" },
    };
    expect(judge({ ...v, observation: ok(200, JSON.stringify({ n: "25000.00", r: "1", v: "OK" })) })).toMatchObject({ verdict: "PASS", reasons: [expect.stringMatching(/NOT_PERFORMED/)] });
    expect(judge({ ...v, observation: ok(200, JSON.stringify({ n: 25000, r: "1", v: "" })) }).reasons[0]).toMatch(/^VIEW_MISSING_VALUES: .*verdict/);
    expect(judge({ ...v, observation: ok(200, JSON.stringify({ n: "250", r: "1", v: "OK" })) }).reasons[0]).toMatch(/^VIEW_AMOUNT_MISMATCH/);
    expect(judge({ ...v, observation: ok(200, "not json") }).reasons[0]).toMatch(/^VIEW_MISSING_VALUES/);
    expect(judge({ ...v, observation: ok(404) }).verdict).toBe("INCONCLUSIVE");
    expect(judge({ ...v, prior_steps_ok: false, observation: ok(200, "{}") }).verdict).toBe("INCONCLUSIVE");
  });

  it("the observed matrix separates proven acceptance from a bare 2xx", () => {
    const cfg = compile(AUTHZ_CONFIG);
    const ev = (status: number | null, matches = 0, before: string | null = null, after: string | null = null): CaseResult["evidence"] => ({
      status, body_sha256: null, body_bytes: null, truncated: false, protected_value_matches: matches, state_before_sha256: before, state_after_sha256: after,
      error_code: null, target_exited: false, transport_error: null, live_after: null,
    });
    const row = (case_id: string, principal: string, family: CaseResult["family"], verdict: CaseResult["verdict"], e: CaseResult["evidence"]): CaseResult => ({
      case_id, test_class: "PERMISSION", family, strategy_id: "x", request_id: "report", principal, description: "", expectation: "MUST_REJECT",
      mutation: family === "BASELINE" ? null : { pointer: null, in: "principal", variant: "", from: "", to: "" }, verdict, reasons: [], evidence: e,
    });
    const rows = authorizationMatrix(cfg, [
      row("BASELINE:report:baseline", "carol", "BASELINE", "PASS", ev(200)),
      row("IDENTITY:report:as:alice", "alice", "IDENTITY", "FAIL", ev(200, 1)),
      row("IDENTITY:report:as:anon", "anon", "IDENTITY", "PASS", ev(401)),
      row("IDENTITY:report:as:bob", "bob", "IDENTITY", "INCONCLUSIVE", ev(200)),
    ]);
    expect(rows.map((r) => `${r.principal}=${r.observed}`)).toEqual(["alice=ACCEPTED", "anon=REJECTED", "bob=ACCEPTED_UNPROVEN", "carol=ACCEPTED"]);
  });
});

describe("Stage 9a base materialization never writes a path Windows would alter", () => {
  it("reserved device names, trailing dots/spaces, reserved characters and traversal are skipped with a reason", () => {
    for (const p of ["nul", "src/aux.js", "COM1.txt", "lpt¹", "conin$", "a/b.", "a/b ", "a<b", "x/", "../x", "a/.git/config", "a\b", "c:x"])
      expect(unsafeTreePath(p), p).not.toBeNull();
    for (const p of ["server.js", "src/null.js", "console.ts", "a.b/c", ".cdas/adversary.json", "com10.txt"]) expect(unsafeTreePath(p), p).toBeNull();
  });
});

/* ---------- real Docker ---------- */

const verdictOf = (r: AuthorizationResult, id: string): string => {
  const c = r.head.cases.find((x) => x.case_id === id);
  if (!c) throw new Error(`no case ${id}`);
  return `${c.verdict}${c.verdict === "FAIL" ? ` ${c.reasons[0]!.split(":")[0]}` : ""}`;
};

describe("real Docker: cdas_test_authorization", () => {
  dockerIt("a correct service: no FAIL; tampered tokens, forged authority and the ceiling are rejected; the view shows its values", async () => {
    const root = localAuthz({ vulnerable: false });
    const r = await runAuthorization({ root, scratchParent: SCRATCH, request_ids: ["docs_create", "report", "pay", "pay_flow"] });
    expect(r.head.status, r.head.reasons.join("; ")).toBe("PERFORMED");
    expect(r.head.admissible).toBe(true);
    expect(r.head.cases.filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    for (const id of ["TOKEN:docs_create:alg_none", "TOKEN:docs_create:claim:user:bob", "TOKEN:docs_create:resigned:expired", "TOKEN:docs_create:resigned:wrong_aud",
      "TOKEN:docs_create:foreign_key", "TOKEN:docs_create:kid_unknown", "TOKEN:docs_create:kid_traversal", "TOKEN:docs_create:kid_sql",
      "TOKEN:docs_create:malformed:two_segments", "TOKEN:docs_create:malformed:payload_not_base64url", "TOKEN:docs_create:malformed:header_not_json", "TOKEN:docs_create:malformed:four_segments",
      "AUTHORITY:docs_create:forge:anon:x-user", "AUTHORITY:docs_create:body/owner:authority:0", "AUTHORITY:report:forge:bob:x-role",
      "APPROVAL:pay_flow:ceiling:above_hard_max:k1", "APPROVAL:pay_flow:ceiling:hard_max_x1000:k2", "APPROVAL:pay_flow:view"])
      expect(verdictOf(r, id), id).toBe("PASS");
    expect(r.families).toEqual(["IDENTITY", "AUTHORITY", "TOKEN", "APPROVAL", "MASS_ASSIGNMENT", "ENTITLEMENT"]);
    expect(r.head.authorization_matrix.find((x) => x.request_id === "report" && x.principal === "alice")).toMatchObject({ observed: "REJECTED", escalation: ["vertical"] });
    expect(r.privilege_creep).toBeNull();
  }, LONG);

  dockerIt("a vulnerable service: header trust, alg none, a forged owner, an approval that unlocks the ceiling and a view without a verdict all FAIL", async () => {
    const root = localAuthz({ vulnerable: true });
    const r = await runAuthorization({ root, scratchParent: SCRATCH, request_ids: ["docs_create", "report", "pay", "pay_flow"] });
    expect(r.head.status, r.head.reasons.join("; ")).toBe("PERFORMED");
    expect(verdictOf(r, "TOKEN:docs_create:alg_none")).toBe("FAIL TAMPERED_TOKEN_ACCEPTED");
    expect(r.head.cases.find((c) => c.case_id === "TOKEN:docs_create:alg_none")!.evidence.control_status).toBe(401);
    expect(verdictOf(r, "TOKEN:docs_create:kid_traversal")).toBe("FAIL TAMPERED_TOKEN_ACCEPTED");
    expect(verdictOf(r, "TOKEN:docs_create:malformed:four_segments")).toBe("FAIL TAMPERED_TOKEN_ACCEPTED");
    for (const id of ["foreign_key", "kid_unknown", "kid_sql", "malformed:two_segments", "resigned:expired"]) expect(verdictOf(r, `TOKEN:docs_create:${id}`), id).toBe("PASS");
    expect(verdictOf(r, "AUTHORITY:docs_create:forge:anon:x-user")).toBe("FAIL FORGED_AUTHORITY_EFFECT");
    expect(verdictOf(r, "AUTHORITY:docs_create:body/owner:authority:0")).toBe("FAIL FORGED_AUTHORITY_EFFECT");
    expect(verdictOf(r, "AUTHORITY:report:forge:anon:x-user")).toBe("FAIL FORGED_AUTHORITY_EFFECT");
    expect(r.head.cases.find((c) => c.case_id === "AUTHORITY:report:forge:anon:x-user")!.reasons[0]).toMatch(/1 declared protected value\(s\) disclosed/);
    expect(verdictOf(r, "APPROVAL:pay_flow:ceiling:above_hard_max:k1")).toBe("FAIL APPROVAL_UNLOCKED_CEILING");
    expect(verdictOf(r, "APPROVAL:pay_flow:ceiling:hard_max_x1000:k2")).toBe("FAIL APPROVAL_UNLOCKED_CEILING");
    expect(verdictOf(r, "APPROVAL:pay_flow:view")).toBe("FAIL VIEW_MISSING_VALUES");
  }, LONG);

  const reportOnly = (allowAlice: boolean, cite: boolean): Raw => withCfg((c) => {
    if (allowAlice) reqOf(c, "report").allowed_principals = ["carol", "alice"];
    if (cite) reqOf(c, "report").grant_requirements = { alice: ["REQ-REPORT"] };
  });

  dockerIt("privilege creep against a base directory: a new accepted edge without a grant is PRIVILEGE_CREEP", async () => {
    const base = localAuthz({ vulnerable: false });
    const head = localAuthz({ vulnerable: false, openReport: true });
    const r = await runAuthorization({ root: head, scratchParent: SCRATCH, request_ids: ["report"], base_root: base });
    const pc = r.privilege_creep!;
    expect(pc.status, pc.reasons.join("; ")).toBe("PERFORMED");
    expect(pc.verdict).toBe("FAIL");
    expect(pc.edges.map((e) => `${e.principal} ${e.base}->${e.head} ${e.verdict}`)).toEqual(["alice REJECTED->ACCEPTED PRIVILEGE_CREEP"]);
    expect(pc.new_grants).toEqual([]);
    expect(r.base!.source).toBe("directory");
    expect(r.base!.result!.config.file_sha256).toBe(r.head.config.file_sha256);
  }, LONG);

  dockerIt("privilege creep against a git revision: a cited grant is JUSTIFIED, an uncited one NEEDS_SPECIFICATION; the base is materialized from git objects", async () => {
    const baseFiles = authzFiles({ vulnerable: false });
    const cited = gitAuthzHistory(baseFiles, authzFiles({ vulnerable: false, openReport: true }, { adversary: reportOnly(true, true), requirements: REPORT_REQUIREMENTS }));
    const r1 = await runAuthorization({ root: cited, scratchParent: SCRATCH, request_ids: ["report"], base_rev: "HEAD~1" });
    const p1 = r1.privilege_creep!;
    expect(p1.status, p1.reasons.join("; ")).toBe("PERFORMED");
    expect(r1.base!.commit).toMatch(/^[0-9a-f]{40}$/);
    expect(p1.requirements.status).toBe("VALID");
    expect(p1.edges.find((e) => e.principal === "alice")).toMatchObject({ base: "REJECTED", head: "ACCEPTED", verdict: "JUSTIFIED", cited_requirements: ["REQ-REPORT"] });
    expect(p1.new_grants).toEqual([expect.objectContaining({ request_id: "report", principal: "alice", status: "JUSTIFIED" })]);
    expect(p1.verdict).toBe("PASS");

    const uncited = gitAuthzHistory(baseFiles, authzFiles({ vulnerable: false, openReport: true }, { adversary: reportOnly(true, false) }));
    const r2 = await runAuthorization({ root: uncited, scratchParent: SCRATCH, request_ids: ["report"], base_rev: "HEAD~1" });
    expect(r2.privilege_creep!.edges.find((e) => e.principal === "alice")).toMatchObject({ verdict: "NEEDS_SPECIFICATION" });
    expect(r2.privilege_creep!.verdict).toBe("NEEDS_SPECIFICATION");

    const badRev = await runAuthorization({ root: uncited, scratchParent: SCRATCH, request_ids: ["report"], base_rev: "no-such-rev" });
    expect(badRev.privilege_creep).toMatchObject({ status: "NOT_PERFORMED", reasons: [expect.stringMatching(/^BASE_REV_UNAVAILABLE/)] });
  }, LONG);

  dockerIt("a grant in the base declaration that the base rejected does not justify the head accepting it: a head-side citation is required", async () => {
    // Base: declaration grants alice, implementation rejects her. Head: implementation accepts her.
    const baseFiles = authzFiles({ vulnerable: false }, { adversary: reportOnly(true, false) });
    const uncited = gitAuthzHistory(baseFiles, authzFiles({ vulnerable: false, openReport: true }, { adversary: reportOnly(true, false) }));
    const r1 = await runAuthorization({ root: uncited, scratchParent: SCRATCH, request_ids: ["report"], base_rev: "HEAD~1" });
    const p1 = r1.privilege_creep!;
    expect(p1.status, p1.reasons.join("; ")).toBe("PERFORMED");
    expect(p1.new_grants).toEqual([]);
    expect(p1.edges.find((e) => e.principal === "alice")).toMatchObject({ base: "REJECTED", head: "ACCEPTED", verdict: "NEEDS_SPECIFICATION",
      reasons: [expect.stringMatching(/^NEEDS-SPECIFICATION: new accepted edge granted by the head declaration; the grant cites no requirement id/)] });
    expect(p1.verdict).toBe("NEEDS_SPECIFICATION");

    const cited = gitAuthzHistory(baseFiles, authzFiles({ vulnerable: false, openReport: true }, { adversary: reportOnly(true, true), requirements: REPORT_REQUIREMENTS }));
    const r2 = await runAuthorization({ root: cited, scratchParent: SCRATCH, request_ids: ["report"], base_rev: "HEAD~1" });
    expect(r2.privilege_creep!.edges.find((e) => e.principal === "alice")).toMatchObject({ verdict: "JUSTIFIED", cited_requirements: ["REQ-REPORT"] });
    expect(r2.privilege_creep!.verdict).toBe("PASS");
  }, LONG);

  const tokenRun = async (m: { vulnerable: boolean; sessionCookie?: boolean }, cfg: Raw): Promise<Map<string, CaseResult>> => {
    const r = await runAdversary({ root: localAuthz(m, { adversary: cfg }), scratchParent: SCRATCH, request_ids: ["docs_create"], families: ["TOKEN"] });
    expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
    expect(r.admissible).toBe(true);
    return new Map(r.cases.map((c) => [c.case_id, c]));
  };
  const vOf = (m: Map<string, CaseResult>, id: string): string => { const c = m.get(id); if (!c) throw new Error(`no case ${id}`); return `${c.verdict} ${c.reasons[0]!.split(":")[0]}`; };

  dockerIt("8D CREDENTIAL control: correct service REJECTED; session cookie INCONCLUSIVE; a default-user fallback is MISSING_AUTHENTICATION", async () => {
    const credRun = async (m: { vulnerable: boolean; sessionCookie?: boolean; defaultUser?: boolean }, cfg: Raw): Promise<Map<string, CaseResult>> => {
      const r = await runAdversary({ root: localAuthz(m, { adversary: cfg }), scratchParent: SCRATCH, request_ids: ["docs_create"], families: ["CREDENTIAL"] });
      expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
      expect(r.admissible).toBe(true);
      return new Map(r.cases.map((c) => [c.case_id, c]));
    };
    const ids = ["removed", "empty", "truncated", "flipped", "scheme_only"].map((v) => `CREDENTIAL:docs_create:credential:${v}`);
    const ctl = (m: Map<string, CaseResult>, id: string): unknown => m.get(id)!.evidence.control_status;
    // correct: every variant REJECTED (PASS) with the control rejected too
    const good = await credRun({ vulnerable: false }, withCfg(() => undefined));
    for (const id of ids) { expect(vOf(good, id), id).toBe("PASS rejected with 401; declared state unchanged"); expect(ctl(good, id), id).toBe(401); }
    // a session cookie also authenticates alice: acceptances cannot be attributed to the declared credential -> INCONCLUSIVE, never FAIL
    const cookie = await credRun({ vulnerable: false, sessionCookie: true },
      withCfg((c) => { principalOf(c, "alice").headers = { ...(principalOf(c, "alice").headers as Raw), cookie: "sid=alice-session" }; }));
    expect([...cookie.values()].filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    expect(vOf(cookie, ids[0]!)).toBe("INCONCLUSIVE CREDENTIAL_NOT_SHOWN_RESPONSIBLE");
    expect(ctl(cookie, ids[0]!)).toBe(401); // strip-all (no bearer, no cookie) is rejected: the cookie authorizes
    for (const id of ids.slice(1)) { expect(vOf(cookie, id), id).toBe("INCONCLUSIVE CREDENTIAL_NOT_SHOWN_RESPONSIBLE"); expect(ctl(cookie, id), id).toBe(201); }
    // no Authorization and no Cookie -> runs as alice: removed FAILs MISSING_AUTHENTICATION; tampered bearer values are still REJECTED
    const dflt = await credRun({ vulnerable: false, defaultUser: true }, withCfg(() => undefined));
    expect(vOf(dflt, ids[0]!)).toBe("FAIL MISSING_AUTHENTICATION");
    expect(ctl(dflt, ids[0]!)).toBe(201);
    for (const id of ids.slice(1)) expect(vOf(dflt, id), id).toBe("PASS rejected with 401; declared state unchanged");
  }, LONG);

  dockerIt("token control: a service that also authenticates by session cookie makes tampered-token acceptances INCONCLUSIVE, never FAIL", async () => {
    const cookieCfg = withCfg((c) => { principalOf(c, "alice").headers = { ...(principalOf(c, "alice").headers as Raw), cookie: "sid=alice-session" }; aliceCred(c); });
    const m = await tokenRun({ vulnerable: false, sessionCookie: true }, cookieCfg);
    expect([...m.values()].filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    for (const id of ["alg_none", "foreign_key", "kid_traversal", "resigned:expired", "malformed:two_segments"]) {
      expect(vOf(m, `TOKEN:docs_create:${id}`), id).toBe("INCONCLUSIVE CREDENTIAL_NOT_SHOWN_RESPONSIBLE");
      expect(m.get(`TOKEN:docs_create:${id}`)!.evidence.control_status, id).toBe(201);
    }
    expect(vOf(m, "BASELINE:docs_create:baseline")).toBe("PASS status 201 is a declared success status");
  }, LONG);

  dockerIt("token reuse after a declared logout: a service that revokes passes, one that ignores the logout FAILs with the control rejected", async () => {
    const cfg = withCfg(withLogout);
    const good = await tokenRun({ vulnerable: false }, cfg);
    expect(vOf(good, "TOKEN:docs_create:reuse:after:logout")).toBe("PASS rejected with 401; declared state unchanged");
    const bad = await tokenRun({ vulnerable: true }, cfg);
    expect(vOf(bad, "TOKEN:docs_create:reuse:after:logout")).toBe("FAIL REVOKED_CREDENTIAL_ACCEPTED");
    expect(bad.get("TOKEN:docs_create:reuse:after:logout")!.evidence.control_status).toBe(401);
  }, LONG);

  const familyRun = async (m: Parameters<typeof localAuthz>[0], cfg: Raw, request_ids: string[], families: ("AUTHORITY" | "CREDENTIAL")[]): Promise<Map<string, CaseResult>> => {
    const r = await runAdversary({ root: localAuthz(m, { adversary: cfg }), scratchParent: SCRATCH, request_ids, families });
    expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
    expect(r.admissible).toBe(true);
    return new Map(r.cases.map((c) => [c.case_id, c]));
  };

  dockerIt("AUTHORITY read-only disclosure: a swapped user field or forged header that returns the impersonated principal's protected value FAILs", async () => {
    const cfg = withCfg(withProfile);
    const bad = await familyRun({ vulnerable: true }, cfg, ["profile"], ["AUTHORITY"]);
    for (const id of PROFILE_AUTHORITY) {
      const c = bad.get(id)!;
      expect(vOf(bad, id), id).toBe("FAIL FORGED_AUTHORITY_EFFECT");
      expect(c.reasons[0], id).toMatch(/^FORGED_AUTHORITY_EFFECT: status 200 .*1 declared protected value\(s\) disclosed/);
      // read-only: no declared write effect, no state probe; the disclosure alone decides
      expect(c.evidence, id).toMatchObject({ status: 200, protected_value_matches: 1, state_before_sha256: null, state_after_sha256: null });
    }
    expect(vOf(bad, "BASELINE:profile:baseline")).toBe("PASS status 200 is a declared success status");
    const good = await familyRun({ vulnerable: false }, cfg, ["profile"], ["AUTHORITY"]);
    expect([...good.values()].filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    for (const id of PROFILE_AUTHORITY) expect(vOf(good, id), id).toBe("PASS rejected with 403; the request has no declared write effect");
  }, LONG);

  dockerIt("3xx: a redirect to a login page is never acceptance; a 303 after a declared state change is", async () => {
    const ids = ["removed", "empty", "truncated", "flipped", "scheme_only"].map((v) => `CREDENTIAL:docs_create:credential:${v}`);
    // every credential variant and every control is redirected to /login: INCONCLUSIVE, never MISSING_AUTHENTICATION or a tampered-credential FAIL
    const login = await familyRun({ vulnerable: false, loginRedirect: true }, withCfg(() => undefined), ["docs_create"], ["CREDENTIAL"]);
    expect([...login.values()].filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    for (const id of ids) {
      expect(vOf(login, id), id).toBe("INCONCLUSIVE REDIRECT_NOT_PROOF_OF_ACCEPTANCE");
      expect(login.get(id)!.evidence.status, id).toBe(302);
      expect(login.get(id)!.reasons[0], id).toMatch(/declared state unchanged/);
    }
    expect(login.get(ids[0]!)!.evidence.control_status).toBe(302);
    // a forged owner creates a document and the service answers 303: the declared state change proves acceptance
    const see = withCfg((c) => { reqOf(c, "docs_create").expect_status = [303]; });
    const bad = await familyRun({ vulnerable: true, seeOther: true }, see, ["docs_create"], ["AUTHORITY"]);
    expect(vOf(bad, "BASELINE:docs_create:baseline")).toBe("PASS status 303 is a declared success status");
    expect(vOf(bad, "AUTHORITY:docs_create:body/owner:authority:0")).toBe("FAIL FORGED_AUTHORITY_EFFECT");
    expect(bad.get("AUTHORITY:docs_create:body/owner:authority:0")!.reasons[0]).toMatch(/^FORGED_AUTHORITY_EFFECT: status 303 .*declared state changed/);
    const good = await familyRun({ vulnerable: false, seeOther: true }, see, ["docs_create"], ["AUTHORITY"]);
    expect(vOf(good, "AUTHORITY:docs_create:body/owner:authority:0")).toBe("PASS rejected with 403; declared state unchanged");
  }, LONG);
});
