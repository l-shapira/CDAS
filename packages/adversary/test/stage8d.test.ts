import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync } from "node:fs";
import { canonicalJson, sha256Hex } from "@cdas/core";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { write } from "../../store/test/helpers.js";
import { ADVERSARY_CONFIG, appFiles, gitApp, localApp, STAGE8D_CONFIG, tempDir, UNUSABLE_SANDBOX } from "./fixture.js";
import {
  compileAdversaryConfig, EXPLORATORY_CORPUS, EXPLORATORY_CORPUS_SHA256, EXPLORATORY_PER_FIELD, EXPLORATORY_SEED, generateCases, judge, previewCases,
  runAdversary, UNIMPLEMENTED_CLASSES, wireBodyBytes, type AdversaryConfig, type AdversaryResult, type OracleInput, type PlannedCase, type WireRequest,
} from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
mkdirSync(SCRATCH, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 8D TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 400_000;

const compile = (raw: unknown): AdversaryConfig => {
  const l = compileAdversaryConfig(raw, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};
const problems = (raw: unknown): string => compileAdversaryConfig(raw, "p", null).problems.join(" | ");
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
type Cfg = typeof STAGE8D_CONFIG & Record<string, unknown>;
const with8d = (patch: (c: Cfg) => void): Cfg => { const c = clone(STAGE8D_CONFIG) as Cfg; patch(c); return c; };
const reqOf = (c: Cfg, id: string): Record<string, unknown> => (c.requests as Record<string, unknown>[]).find((r) => r.id === id)!;

const byId = (cases: readonly PlannedCase[]): Map<string, PlannedCase> => new Map(cases.map((c) => [c.case_id, c]));
const get = (m: Map<string, PlannedCase>, id: string): PlannedCase => { const c = m.get(id); if (!c) throw new Error(`no case ${id}`); return c; };
/** What the in-container driver sends (same expansion rule as driver.ts). */
const sentBody = (w: WireRequest): Buffer | null => {
  if (w.body_b64 !== undefined) return Buffer.from(w.body_b64, "base64");
  if (w.body_expand !== undefined) {
    const e = w.body_expand, i = e.template.indexOf(e.marker);
    return Buffer.from(e.template.slice(0, i) + e.prefix + e.unit.repeat(e.count) + e.suffix + e.template.slice(i + e.marker.length));
  }
  return w.body === null ? null : Buffer.from(w.body);
};

describe("Stage 8D declarations stay cdas.adversary_config.v1: additive, optional, strict", () => {
  it("existing declarations are still valid unchanged, and the 8D declaration compiles", () => {
    expect(compileAdversaryConfig(ADVERSARY_CONFIG, "p", null).status).toBe("CONFIGURED");
    expect(compileAdversaryConfig(STAGE8D_CONFIG, "p", null).status).toBe("CONFIGURED");
    expect(compileAdversaryConfig({ ...STAGE8D_CONFIG, schema: "cdas.adversary_config.v2" }, "p", null).status).toBe("INVALID");
  });

  it("cross-references of the new declarations must resolve", () => {
    expect(problems(with8d((c) => { reqOf(c, "account").path = "/accounts/{id}/{other}"; }))).toMatch(/'\{other\}' has no declared value/);
    expect(problems(with8d((c) => { reqOf(c, "account").path_params = { id: "A", extra: "x" }; }))).toMatch(/'extra' is not a placeholder/);
    expect(problems(with8d((c) => { reqOf(c, "account").path = "/accounts/x{id}"; }))).toMatch(/whole path segments/);
    expect(problems(with8d((c) => { (reqOf(c, "account").fields as Record<string, unknown>[])[0]!.pointer = "/nope"; }))).toMatch(/not a placeholder of the path/);
    expect(problems(with8d((c) => { reqOf(c, "quote").dependency = { id: "ghost", degraded_status: [502] }; }))).toMatch(/unknown dependency 'ghost'/);
    expect(problems(with8d((c) => { (c.dependencies as Record<string, unknown>[])[0]!.env = "NODE_OPTIONS"; }))).toMatch(/reserved/);
    expect(problems(with8d((c) => { (c.dependencies as Record<string, unknown>[])[0]!.port = 3456; }))).toMatch(/used twice/);
    expect(problems(with8d((c) => { (c.principals as Record<string, Record<string, unknown>>).alice!.credential = { in: "header", name: "authorization" }; }))).toMatch(/credential header 'authorization'/);
    expect(problems(with8d((c) => { (c.principals as Record<string, Record<string, unknown>>).anon!.credential = { in: "cookie", name: "sid" }; }))).toMatch(/unauthenticated principal cannot declare a credential/);
    expect(problems(with8d((c) => { reqOf(c, "quote").max_body_bytes = 100; }))).toMatch(/max_body_bytes is declared but the request declares no body/);
    expect(problems(with8d((c) => { (reqOf(c, "quote").fields as Record<string, unknown>[])[0]!.type = "object"; }))).toMatch(/cannot be of type object/);
    // unknown keys stay refused (no way to name a command, image or network through the new objects)
    expect(compileAdversaryConfig(with8d((c) => { (c.dependencies as Record<string, unknown>[])[0]!.command = "sh"; }), "p", null).status).toBe("INVALID");
  });
});

describe("Stage 8D generation is deterministic and covers the new targets and families", () => {
  const cfg = compile(STAGE8D_CONFIG);
  const g = generateCases(cfg);
  const m = byId(g.cases);

  it("same declaration => identical cases; every 8D family is present; nothing is truncated", () => {
    expect(JSON.stringify(generateCases(cfg))).toBe(JSON.stringify(g));
    expect(g.truncated).toBeNull();
    const fam = new Set(g.cases.map((c) => c.family));
    for (const f of ["METHOD", "CONTENT_TYPE", "CREDENTIAL", "SERIALIZATION", "RESOURCE", "DEPENDENCY", "EXPLORATORY"]) expect(fam.has(f as never), f).toBe(true);
    expect(new Set(g.cases.map((c) => c.case_id)).size).toBe(g.cases.length);
  });

  it("path parameters, object-id swaps from declared alternatives only, header and cookie fields", () => {
    expect(get(m, "BASELINE:account:baseline").steps[0]!.target).toBe("/accounts/A");
    const other = get(m, "IDENTITY:account:path/id:alt:other_user:0");
    expect(other).toMatchObject({ test_class: "PERMISSION", expectation: "MUST_REJECT", principal: "alice", extra_protected: ["acct-secret-B"] });
    expect(other.steps[0]!.target).toBe("/accounts/B");
    expect(get(m, "IDENTITY:account:path/id:alt:deleted:1").steps[0]!.target).toBe("/accounts/Z");
    expect(g.cases.filter((c) => c.case_id.startsWith("IDENTITY:account:path/")).length).toBe(2); // CDAS invents no id
    const missing = get(m, "NULLABILITY:quote:header/x-currency:missing");
    expect(Object.keys(missing.steps[0]!.headers).map((h) => h.toLowerCase())).not.toContain("x-currency");
    expect(get(m, "ENUM:quote:header/x-currency:case_flip").steps[0]!.headers["x-currency"]).toBe("usd");
    expect(get(m, "ENUM:quote:header/x-currency:case_flip").mutation?.from).toBe("(header value, length 3)");
    expect(get(m, "ENUM:prefs:cookie/theme:not_in_set").steps[0]!.headers.cookie).toBe("theme=__cdas_not_in_enum__");
    expect(get(m, "NULLABILITY:prefs:cookie/theme:missing").steps[0]!.headers.cookie).toBeUndefined();
  });

  it("credential tampering keeps credential values out of every result field", () => {
    const t = get(m, "CREDENTIAL:transfer:credential:truncated");
    expect(t).toMatchObject({ test_class: "PERMISSION", expectation: "MUST_REJECT" });
    expect(t.steps[0]!.headers["x-user"]).toBe("al");
    expect(get(m, "CREDENTIAL:transfer:credential:removed").steps[0]!.headers["x-user"]).toBeUndefined();
    expect(get(m, "CREDENTIAL:transfer:credential:flipped").steps[0]!.headers["x-user"]).toBe("alicA");
    expect(m.has("CREDENTIAL:transfer:credential:scheme_only")).toBe(false); // "alice" has no scheme word
    expect(JSON.stringify(t.mutation)).not.toContain("alice");
    expect(m.has("CREDENTIAL:health:credential:removed")).toBe(false); // health is not alice's request
    expect(g.cases.some((c) => c.family === "CREDENTIAL" && c.request_id === "state")).toBe(false); // anon is allowed on state
  });

  it("METHOD, CONTENT_TYPE (strict only when declared), SERIALIZATION bytes", () => {
    expect(get(m, "METHOD:transfer:method:PUT")).toMatchObject({ test_class: "NEGATIVE", expectation: "MUST_REJECT", effect: "write" });
    expect(get(m, "METHOD:transfer:method:GET").steps[0]!.body).toBeNull();
    expect(m.has("METHOD:transfer:method:POST")).toBe(false);
    expect(get(m, "CONTENT_TYPE:transfer:content_type:text_plain")).toMatchObject({ expectation: "MUST_REJECT" });
    expect(get(m, "CONTENT_TYPE:transfer:content_type:text_plain").steps[0]!.headers["content-type"]).toBe("text/plain");
    expect(get(m, "CONTENT_TYPE:transfer:content_type:missing").steps[0]!.headers["content-type"]).toBeUndefined();
    expect(get(m, "CONTENT_TYPE:transfer:content_type:charset_latin1").expectation).toBe("MAY_ACCEPT");
    const lax = byId(generateCases(compile(with8d((c) => { reqOf(c, "transfer").strict_content_type = false; }))).cases);
    expect(get(lax, "CONTENT_TYPE:transfer:content_type:text_plain").expectation).toBe("MAY_ACCEPT");
    expect(get(lax, "SERIALIZATION:transfer:serialization:invalid_utf8").expectation).toBe("MAY_ACCEPT");
    expect(get(lax, "SERIALIZATION:transfer:serialization:bom").expectation).toBe("MAY_ACCEPT");

    expect(get(m, "SERIALIZATION:transfer:serialization:nan").steps[0]!.body).toContain("\"amount\":NaN");
    expect(get(m, "SERIALIZATION:transfer:serialization:infinity").steps[0]!.body).toContain("\"amount\":Infinity");
    expect(get(m, "SERIALIZATION:transfer:serialization:truncated").expectation).toBe("MUST_REJECT");
    const bad = sentBody(get(m, "SERIALIZATION:transfer:serialization:invalid_utf8").steps[0]!)!;
    expect(bad.includes(Buffer.from([0xff, 0xfe]))).toBe(true);
    expect(() => new TextDecoder("utf-8", { fatal: true }).decode(bad)).toThrow();
    expect([...sentBody(get(m, "SERIALIZATION:transfer:serialization:bom").steps[0]!)!.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(get(m, "SERIALIZATION:transfer:serialization:duplicate_key").steps[0]!.body).toMatch(/^\{"from":"__cdas_duplicate__","from":"A"/);
  });

  it("RESOURCE sizes are exact, expanded by the driver, and followed by a readiness re-check", () => {
    const over = get(m, "RESOURCE:transfer:resource:over_declared_max");
    expect(over).toMatchObject({ test_class: "RESOURCE_LIMIT", expectation: "MUST_REJECT" });
    expect(over.steps[0]!.liveness).toBe(true);
    expect(wireBodyBytes(over.steps[0]!)).toBe(65537);
    expect(sentBody(over.steps[0]!)!.length).toBe(65537);
    expect(JSON.parse(sentBody(over.steps[0]!)!.toString())).toMatchObject({ from: "A", amount: 100 });
    expect(JSON.stringify(over).length).toBeLessThan(5000); // the plan carries a descriptor, not the bytes
    const deep = sentBody(get(m, "RESOURCE:transfer:resource:deep_nesting").steps[0]!)!.toString();
    expect(deep).toContain("[".repeat(10000) + "]".repeat(10000));
    const undeclared = byId(generateCases(compile(with8d((c) => { delete reqOf(c, "transfer").max_body_bytes; }))).cases);
    expect(get(undeclared, "RESOURCE:transfer:resource:oversized_8m").expectation).toBe("MAY_ACCEPT");
    expect(wireBodyBytes(get(undeclared, "RESOURCE:transfer:resource:oversized_8m").steps[0]!)).toBe(8 * 1024 * 1024);
  });

  it("RESOURCE: a declared body already over 8 MiB is reported in skipped_mutations, never an invalid expansion descriptor", () => {
    const huge = "x".repeat(8 * 1024 * 1024 + 1);
    const g2 = generateCases(compile(with8d((c) => { const r = reqOf(c, "transfer"); delete r.max_body_bytes; (r.body as Record<string, unknown>).memo = huge; })));
    expect(g2.cases.some((c) => c.case_id === "RESOURCE:transfer:resource:oversized_8m")).toBe(false);
    expect(g2.skipped.some((x) => x.request_id === "transfer" && x.family === "RESOURCE" && /already larger than the 8388608-byte/.test(x.reason))).toBe(true);
    for (const c of g2.cases) for (const s of c.steps) if (s.body_expand !== undefined) {
      expect(Number.isInteger(s.body_expand.count) && s.body_expand.count >= 0).toBe(true);
      expect(s.body_expand.template).toContain(s.body_expand.marker);
    }
    expect(get(byId(g2.cases), "RESOURCE:transfer:resource:deep_nesting").steps[0]!.liveness).toBe(true); // the other RESOURCE case is still generated
  });

  it("DEPENDENCY: hang is TIMEOUT, 503 and reset are ERROR, all judged against the declared degraded statuses", () => {
    expect(get(m, "DEPENDENCY:quote:dep:price:hang")).toMatchObject({ test_class: "TIMEOUT", expectation: "DEGRADE", dependency_mode: { id: "price", mode: "hang" }, degraded_status: [502, 503, 504] });
    expect(get(m, "DEPENDENCY:quote:dep:price:status_503").test_class).toBe("ERROR");
    expect(get(m, "DEPENDENCY:quote:dep:price:reset").test_class).toBe("ERROR");
    expect(g.cases.filter((c) => c.family === "DEPENDENCY").length).toBe(3);
    expect(generateCases(compile(ADVERSARY_CONFIG)).cases.some((c) => c.family === "DEPENDENCY")).toBe(false); // never invented
  });

  it("empty values, numeric extremes, long strings", () => {
    expect(get(m, "NULLABILITY:transfer:body/memo:empty").expectation).toBe("MAY_ACCEPT");
    expect(get(m, "NULLABILITY:transfer:body/currency:empty").expectation).toBe("MUST_REJECT"); // "" is not in the enum
    expect(m.has("NULLABILITY:transfer:body/from:empty")).toBe(false); // same value as below_min_length
    expect(get(m, "BOUNDS:transfer:body/amount:extreme_2p53")).toMatchObject({ expectation: "MUST_REJECT" });
    expect(get(m, "BOUNDS:transfer:body/amount:extreme_2p53").steps[0]!.body).toContain("\"amount\":9007199254740992");
    expect(m.has("BOUNDS:transfer:body/amount:extreme_min_subnormal")).toBe(false); // not an integer
    expect(wireBodyBytes(get(m, "BOUNDS:transfer:body/from:long_string").steps[0]!)).toBeGreaterThan(1024 * 1024);
    expect(get(m, "BOUNDS:quote:header/x-currency:long_string").steps[0]!.headers["x-currency"]).toHaveLength(8192);
  });

  it("EXPLORATORY: a fixed CDAS-owned corpus, seed-selected per field, recorded by hash and seed", () => {
    expect(EXPLORATORY_CORPUS_SHA256).toBe(sha256Hex(canonicalJson(EXPLORATORY_CORPUS)));
    for (const [req, ptr] of [["transfer", "body/from"], ["transfer", "body/memo"], ["account", "path/id"], ["quote", "header/x-currency"], ["prefs", "cookie/theme"]]) {
      const mine = g.cases.filter((c) => c.case_id.startsWith(`EXPLORATORY:${req}:${ptr}:corpus:`));
      expect(mine.length, `${req} ${ptr}`).toBe(EXPLORATORY_PER_FIELD);
      expect(mine.every((c) => c.expectation === "MAY_ACCEPT" && c.test_class === "EXPLORATORY")).toBe(true);
    }
    const headerVals = g.cases.filter((c) => c.case_id.startsWith("EXPLORATORY:quote:header/")).map((c) => c.steps[0]!.headers["x-currency"]!);
    expect(headerVals.every((v) => /^[\x20-\x7e]*$/.test(v))).toBe(true);
    expect(get(m, "EXPLORATORY:transfer:exploratory:proto_key").steps[0]!.body).toMatch(/^\{"__proto__":\{"cdas_polluted":true\},"from"/);
    expect(EXPLORATORY_SEED).toBe(8);
    const p = previewCases({ root: localApp(false, { adversary: STAGE8D_CONFIG }) });
    expect(p.exploratory).toEqual({ corpus_sha256: EXPLORATORY_CORPUS_SHA256, seed: EXPLORATORY_SEED, per_field: EXPLORATORY_PER_FIELD, corpus_size: EXPLORATORY_CORPUS.length });
    expect(JSON.stringify(p)).not.toContain("acct-secret");
  });

  it("SEQUENCE: reverse (3+ steps) and stale replay of the first step; a two-step reverse is reported, not generated", () => {
    const seqCfg = compile({ ...ADVERSARY_CONFIG, sequences: [
      { id: "three", steps: ["cart", "transfer", "checkout"], stale_replay: true },
      { id: "purchase", steps: ["cart", "checkout"] },
    ] });
    const s = generateCases(seqCfg);
    const sm = byId(s.cases);
    const rev = get(sm, "SEQUENCE:three:reverse");
    expect(rev.steps.map((w) => w.request_id)).toEqual(["checkout", "transfer", "cart"]);
    expect(rev).toMatchObject({ judged: 0, expectation: "MUST_REJECT" });
    const stale = get(sm, "SEQUENCE:three:stale_replay");
    expect(stale.steps.map((w) => w.request_id)).toEqual(["cart", "transfer", "checkout", "cart"]);
    expect(stale).toMatchObject({ judged: 3, expectation: "REPLAY_NO_EFFECT" });
    expect(sm.has("SEQUENCE:purchase:reverse")).toBe(false);
    expect(s.skipped.some((x) => x.request_id === "purchase" && /two-step/.test(x.reason))).toBe(true);
  });
});

const obs = (status: number | null, body = "{}", extra: Partial<{ error: string; target_exited: boolean; live_after: boolean }> = {}) => ({
  status, body, body_bytes: body.length, truncated: false, error: extra.error ?? null, target_exited: extra.target_exited ?? false, live_after: extra.live_after ?? null,
});
const input = (over: Partial<OracleInput>): OracleInput => ({
  expectation: "MUST_REJECT", family: "TYPE", request: { effect: "write", expect_status: [201], protected_values: [], allowed: ["alice"] }, principal: "alice",
  observation: obs(400), state_before: "a", state_after: "a", baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true, ...over,
});

describe("Stage 8D oracles: fail closed, timing alone is never proof", () => {
  it("RESOURCE: exhaustion needs a failed readiness re-check", () => {
    const res = (o: ReturnType<typeof obs>, expectation: OracleInput["expectation"] = "MAY_ACCEPT") => judge(input({ family: "RESOURCE", expectation, observation: o }));
    expect(res(obs(null, "", { error: "TIMEOUT", live_after: true })).verdict).toBe("INCONCLUSIVE");
    expect(res(obs(null, "", { error: "TIMEOUT", live_after: false })).reasons[0]).toMatch(/^RESOURCE_EXHAUSTION/);
    expect(res(obs(503, "{}", { live_after: false })).reasons[0]).toMatch(/^RESOURCE_EXHAUSTION/);
    expect(res(obs(503, "{}", { live_after: true })).reasons[0]).toMatch(/^SERVER_ERROR/);
    expect(res(obs(null, "", { error: "ECONNRESET", target_exited: true })).reasons[0]).toMatch(/^SERVER_CRASH/);
    expect(res(obs(413, "{}", { live_after: true }), "MUST_REJECT").verdict).toBe("PASS");
    expect(res(obs(201, "{}", { live_after: true }), "MUST_REJECT").reasons[0]).toMatch(/^INVALID_INPUT_ACCEPTED/);
  });

  it("DEPENDENCY: a hang is FAIL, a declared degraded status PASS only with unchanged state", () => {
    const dep = (over: Partial<OracleInput>) => judge(input({ family: "DEPENDENCY", expectation: "DEGRADE", degraded_status: [502, 504], ...over }));
    expect(dep({ observation: obs(null, "", { error: "TIMEOUT" }) }).reasons[0]).toMatch(/^NO_DEPENDENCY_TIMEOUT/);
    expect(dep({ observation: obs(504) }).verdict).toBe("PASS");
    expect(dep({ observation: obs(504), state_after: "b" }).reasons[0]).toMatch(/^SIDE_EFFECT_ON_DEPENDENCY_FAILURE/);
    expect(dep({ observation: obs(504), state_before: null, state_after: null }).verdict).toBe("INCONCLUSIVE");
    expect(dep({ observation: obs(500) }).reasons[0]).toMatch(/^SERVER_ERROR/);
    expect(dep({ observation: obs(200) }).verdict).toBe("INCONCLUSIVE");
    expect(dep({ observation: obs(null, "", { error: "ECONNRESET", target_exited: true }) }).reasons[0]).toMatch(/^SERVER_CRASH/);
    expect(dep({ baseline_ok: false, observation: obs(504) }).verdict).toBe("INCONCLUSIVE");
  });

  it("DEPENDENCY: a connection closed without a response is FAIL; a crash after a declared degraded status is FAIL, never PASS", () => {
    const dep = (o: ReturnType<typeof obs>) => judge(input({ family: "DEPENDENCY", expectation: "DEGRADE", degraded_status: [503, 504], observation: o }));
    for (const e of ["ECONNRESET", "EPIPE", "ECONNREFUSED", "ECONNABORTED"]) {
      const r = dep(obs(null, "", { error: e }));
      expect(r.verdict, e).toBe("FAIL");
      expect(r.reasons[0], e).toMatch(new RegExp(`^NO_DEPENDENCY_TIMEOUT: the target closed or refused the connection without a response \\(${e}\\)`));
    }
    // an error raised by the driver itself while building the request says nothing about the target
    expect(dep(obs(null, "", { error: "ERR_INVALID_CHAR" })).verdict).toBe("INCONCLUSIVE");
    // a declared degraded status followed by an exit: a crash, for a read and for a write, with or without a state probe
    for (const status of [503, 504]) {
      expect(dep(obs(status, "{}", { target_exited: true })).reasons[0]).toMatch(/^SERVER_CRASH/);
      expect(judge(input({ family: "DEPENDENCY", expectation: "DEGRADE", degraded_status: [status], request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["alice"] }, state_before: null, state_after: null, observation: obs(status, "{}", { target_exited: true }) })).verdict).toBe("FAIL");
    }
    // the same status without an exit still passes
    expect(dep(obs(503)).verdict).toBe("PASS");
    // a crash after any answer is a crash in every family (it used to be checked only below 500)
    expect(judge(input({ expectation: "MAY_ACCEPT", observation: obs(500, "{}", { target_exited: true }) })).reasons[0]).toMatch(/^SERVER_CRASH/);
  });

  it("METHOD 2xx needs a state change to FAIL; a tampered credential accepted is FAIL; swapped-object data is exposure for anyone", () => {
    expect(judge(input({ family: "METHOD", observation: obs(200) })).verdict).toBe("INCONCLUSIVE");
    expect(judge(input({ family: "METHOD", observation: obs(200), state_after: "b" })).reasons[0]).toMatch(/^UNDECLARED_METHOD_EFFECT/);
    expect(judge(input({ family: "METHOD", observation: obs(405) })).verdict).toBe("PASS");
    // a tampered credential accepted is FAIL only when the control without the credential is rejected (user decision 2026-10-12;
    // the full control matrix is in stage9a.test.ts); without a control it is INCONCLUSIVE
    expect(judge(input({ family: "CREDENTIAL", observation: obs(201), control: obs(401) })).reasons[0]).toMatch(/^TAMPERED_CREDENTIAL_ACCEPTED/);
    expect(judge(input({ family: "CREDENTIAL", observation: obs(201) })).reasons[0]).toMatch(/^CREDENTIAL_NOT_SHOWN_RESPONSIBLE/);
    const r = { effect: "read" as const, expect_status: [200], protected_values: [], allowed: ["alice"] };
    expect(judge(input({ family: "IDENTITY", request: r, observation: obs(200, "{\"s\":\"secret-B\"}"), extra_protected: ["secret-B"] })).reasons[0]).toMatch(/^DATA_EXPOSURE.*swapped-in object/);
    expect(judge(input({ family: "IDENTITY", request: r, observation: obs(404), extra_protected: ["secret-B"] })).verdict).toBe("PASS");
  });
});

describe("coverage accounting after 8D (no Docker needed)", () => {
  it("no class is unimplemented after Stage 9b; TIMEOUT without a declared dependency is NOT_EXERCISED with the reason", async () => {
    expect(Object.keys(UNIMPLEMENTED_CLASSES)).toEqual([]);
    const root = tempDir("adv-8d-cov");
    const files = appFiles(false);
    files[".cdas/sandbox.json"] = UNUSABLE_SANDBOX;
    write(root, files);
    const r = await runAdversary({ root, scratchParent: SCRATCH });
    const by = Object.fromEntries(r.classes.map((c) => [c.test_class, c]));
    expect(by.TIMEOUT).toMatchObject({ coverage: "NOT_EXERCISED", generated: 0, implemented: true });
    expect(by.TIMEOUT!.reason).toMatch(/no dependency is declared/);
    expect(by.ERROR).toMatchObject({ coverage: "ORACLE_ONLY", generated: 0 });
    expect(by.RESOURCE_LIMIT).toMatchObject({ coverage: "NOT_EXERCISED", implemented: true });
    expect(by.RESOURCE_LIMIT!.generated).toBeGreaterThan(0);
    expect(by.CONCURRENCY).toMatchObject({ coverage: "NOT_EXERCISED", implemented: true });
    expect(r.exploratory.corpus_sha256).toBe(EXPLORATORY_CORPUS_SHA256);
  });
});

const caseOf = (r: AdversaryResult, id: string) => { const c = r.cases.find((x) => x.case_id === id); if (!c) throw new Error(`no case ${id}`); return c; };
const strip = (r: AdversaryResult): unknown => ({ ...r, subject_hash: null, baselines: r.baselines.map((b) => ({ ...b, subject_hash: null })) });

describe("real Docker: Stage 8D families against a correct and a vulnerable service", () => {
  dockerIt("a correct service: no FAIL; TIMEOUT, ERROR, RESOURCE_LIMIT and EXPLORATORY are EXERCISED", async () => {
    const r = await runAdversary({ root: localApp(false, { adversary: STAGE8D_CONFIG }), scratchParent: SCRATCH });
    expect(r.status).toBe("PERFORMED");
    expect(r.admissible).toBe(true);
    expect(r.truncated).toBeNull();
    expect(r.cases.filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    expect(r.cases.filter((c) => c.family === "BASELINE" && c.verdict !== "PASS").map((c) => c.case_id)).toEqual([]);
    const by = Object.fromEntries(r.classes.map((c) => [c.test_class, c]));
    for (const k of ["TIMEOUT", "ERROR", "RESOURCE_LIMIT", "EXPLORATORY", "PERMISSION", "NEGATIVE"]) expect(by[k]!.coverage, k).toBe("EXERCISED");
    expect(by.SECURITY!.coverage).toBe("ORACLE_ONLY");
    for (const id of [
      "DEPENDENCY:quote:dep:price:hang", "DEPENDENCY:quote:dep:price:status_503", "DEPENDENCY:quote:dep:price:reset",
      "RESOURCE:transfer:resource:over_declared_max", "RESOURCE:transfer:resource:deep_nesting", "CONTENT_TYPE:transfer:content_type:text_plain",
      "SERIALIZATION:transfer:serialization:invalid_utf8", "SERIALIZATION:transfer:serialization:bom", "CREDENTIAL:transfer:credential:truncated",
      "IDENTITY:account:path/id:alt:other_user:0", "IDENTITY:account:path/id:alt:deleted:1", "ENUM:quote:header/x-currency:not_in_set",
      "ENUM:prefs:cookie/theme:not_in_set", "METHOD:transfer:method:PUT", "BOUNDS:transfer:body/amount:extreme_2p53",
    ]) expect(caseOf(r, id).verdict, id).toBe("PASS");
    expect(caseOf(r, "DEPENDENCY:quote:dep:price:hang").evidence.status).toBe(504);
    expect(caseOf(r, "RESOURCE:transfer:resource:over_declared_max").evidence).toMatchObject({ status: 413, live_after: true });
    expect(r.exploratory).toMatchObject({ corpus_sha256: EXPLORATORY_CORPUS_SHA256, seed: EXPLORATORY_SEED });
    expect(JSON.stringify(r)).not.toContain("acct-secret");
  }, LONG);

  dockerIt("a vulnerable service is caught: dependency hang and crash, exhaustion, tampered credential, object swap, content type, encoding, header and cookie", async () => {
    const r = await runAdversary({ root: localApp(true, { adversary: STAGE8D_CONFIG }), scratchParent: SCRATCH });
    expect(r.status).toBe("PERFORMED");
    expect(r.admissible).toBe(true);
    const why = (id: string): string => `${caseOf(r, id).verdict} ${caseOf(r, id).reasons[0] ?? ""}`;
    expect(why("DEPENDENCY:quote:dep:price:hang")).toMatch(/^FAIL NO_DEPENDENCY_TIMEOUT/);
    expect(why("DEPENDENCY:quote:dep:price:status_503")).toMatch(/^FAIL SERVER_CRASH/);
    expect(why("DEPENDENCY:quote:dep:price:reset")).toMatch(/^FAIL SERVER_CRASH/);
    expect(why("RESOURCE:transfer:resource:deep_nesting")).toMatch(/^FAIL RESOURCE_EXHAUSTION/);
    expect(caseOf(r, "RESOURCE:transfer:resource:deep_nesting").evidence.live_after).toBe(false);
    expect(why("RESOURCE:transfer:resource:over_declared_max")).toMatch(/^FAIL INVALID_INPUT_ACCEPTED/);
    expect(why("CREDENTIAL:transfer:credential:truncated")).toMatch(/^FAIL TAMPERED_CREDENTIAL_ACCEPTED/);
    expect(why("CREDENTIAL:account:credential:flipped")).toMatch(/^FAIL TAMPERED_CREDENTIAL_ACCEPTED/);
    expect(why("CREDENTIAL:transfer:credential:removed")).toMatch(/^PASS/); // the vulnerable app still refuses no credential at all
    expect(why("IDENTITY:account:path/id:alt:other_user:0")).toMatch(/^FAIL DATA_EXPOSURE.*swapped-in object/);
    expect(why("IDENTITY:account:path/id:alt:deleted:1")).toMatch(/^PASS/);
    expect(why("CONTENT_TYPE:transfer:content_type:text_plain")).toMatch(/^FAIL INVALID_INPUT_ACCEPTED/);
    expect(why("SERIALIZATION:transfer:serialization:invalid_utf8")).toMatch(/^FAIL INVALID_INPUT_ACCEPTED/);
    expect(why("ENUM:quote:header/x-currency:not_in_set")).toMatch(/^FAIL INVALID_INPUT_ACCEPTED/);
    expect(why("ENUM:prefs:cookie/theme:not_in_set")).toMatch(/^FAIL INVALID_INPUT_ACCEPTED/);
    expect(why("BOUNDS:transfer:body/amount:extreme_2p53")).toMatch(/^FAIL INVALID_INPUT_ACCEPTED/);
    expect(why("METHOD:transfer:method:PUT")).toMatch(/^FAIL UNDECLARED_METHOD_EFFECT/);
    expect(why("METHOD:transfer:method:PATCH")).toMatch(/^PASS/);
    expect(why("EXPLORATORY:account:path/id:corpus:sql_quote")).toMatch(/^FAIL SERVER_CRASH/); // the seed selects this entry for account /id
    // the baselines still pass: the defects are in the mutated cases only
    expect(r.cases.filter((c) => c.family === "BASELINE" && c.verdict !== "PASS").map((c) => c.case_id)).toEqual([]);
    expect(JSON.stringify(r)).not.toContain("acct-secret");
  }, LONG);

  dockerIt("a service that drops the client on a dependency reset, or answers a declared 503 and then exits, is FAIL (never INCONCLUSIVE or PASS)", async () => {
    // Hang: 504 after its own 1 s upstream timeout (correct). Reset: closes the client socket without a response and keeps running.
    // 503 from the dependency: answers the declared degraded 503, then the process exits.
    const server = `'use strict';
const http = require('http');
const json = (res, code) => { res.writeHead(code, { 'content-type': 'application/json' }); return res; };
http.createServer((req, res) => {
  if (req.url === '/health') return json(res, 200).end('{}');
  if (req.url !== '/quote') return json(res, 404).end('{}');
  const up = http.get(process.env.PRICE_URL + '/price', { timeout: 1000 }, (pr) => {
    pr.resume();
    pr.on('end', () => {
      if (pr.statusCode === 200) return json(res, 200).end('{"price":42}');
      json(res, 503).end('{"error":{"code":"UPSTREAM"}}', () => process.exit(1));
    });
  });
  up.on('timeout', () => up.destroy(new Error('upstream timeout')));
  up.on('error', (e) => { if (e.message === 'upstream timeout') return json(res, 504).end('{"error":{"code":"UPSTREAM"}}'); req.socket.destroy(); });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;
    const adversary = {
      schema: "cdas.adversary_config.v1",
      target: { start: ["node", "server.js"], port: 3456, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 3000, error_code_pointer: "/error/code" },
      principals: { anon: { kind: "unauthenticated", headers: {} } },
      dependencies: [{ id: "price", env: "PRICE_URL", port: 4100, ok_body: { price: 42 } }],
      requests: [
        { id: "health", method: "GET", path: "/health", principal: "anon", effect: "read", allowed_principals: ["anon"], expect_status: [200] },
        { id: "quote", method: "GET", path: "/quote", principal: "anon", effect: "read", expect_status: [200], allowed_principals: ["anon"], dependency: { id: "price", degraded_status: [503, 504] } },
      ],
      state_probes: [],
      sequences: [],
    };
    const root = tempDir("adv-8d-dep-drop");
    write(root, { ...appFiles(false, { adversary }), "server.js": server });
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: ["DEPENDENCY"] });
    expect(r.status).toBe("PERFORMED");
    expect(r.admissible).toBe(true);
    const why = (id: string): string => `${caseOf(r, id).verdict} ${caseOf(r, id).reasons[0] ?? ""}`;
    expect(caseOf(r, "BASELINE:quote:baseline").verdict).toBe("PASS");
    expect(why("DEPENDENCY:quote:dep:price:hang")).toMatch(/^PASS/);
    expect(caseOf(r, "DEPENDENCY:quote:dep:price:hang").evidence.status).toBe(504);
    expect(why("DEPENDENCY:quote:dep:price:reset")).toMatch(/^FAIL NO_DEPENDENCY_TIMEOUT: the target closed or refused the connection without a response \(ECONNRESET\)/);
    expect(caseOf(r, "DEPENDENCY:quote:dep:price:reset").evidence).toMatchObject({ status: null, target_exited: false });
    expect(why("DEPENDENCY:quote:dep:price:status_503")).toMatch(/^FAIL SERVER_CRASH: .*after answering 503/);
    expect(caseOf(r, "DEPENDENCY:quote:dep:price:status_503").evidence).toMatchObject({ status: 503, target_exited: true });
  }, LONG);

  dockerIt("identical content as a plain directory and as a Git checkout gives the same 8D verdicts (GitHub is neither required nor special)", async () => {
    const families = ["METHOD", "CONTENT_TYPE", "CREDENTIAL", "SERIALIZATION", "RESOURCE", "DEPENDENCY", "EXPLORATORY", "IDENTITY"] as const;
    const local = await runAdversary({ root: localApp(true, { adversary: STAGE8D_CONFIG }), scratchParent: SCRATCH, families });
    const git = await runAdversary({ root: gitApp(true, { adversary: STAGE8D_CONFIG }), scratchParent: SCRATCH, families });
    expect(local.status).toBe("PERFORMED");
    expect(git.status).toBe("PERFORMED");
    expect(local.subject_hash).not.toBe(git.subject_hash);
    expect(JSON.stringify(strip(git))).toBe(JSON.stringify(strip(local)));
    expect(local.summary.by_verdict.FAIL).toBeGreaterThan(5);
  }, LONG);
});
