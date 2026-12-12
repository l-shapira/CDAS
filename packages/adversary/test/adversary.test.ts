import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import {
  ADVERSARY_CONFIG, appFiles, FAMILIES_8C, gitApp, localApp, tempDir, UNUSABLE_SANDBOX,
} from "./fixture.js";
import {
  compileAdversaryConfig, generateCases, judge, loadAdversaryConfig, previewCases, runAdversary, stateHash, STRATEGIES, TEST_CLASSES,
  UNIMPLEMENTED_CLASSES, type AdversaryConfig, type AdversaryResult, type OracleInput,
} from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
mkdirSync(SCRATCH, { recursive: true });

const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER ADVERSARY TESTS SKIPPED: ${probe.reasons.join("; ")}`);

const cfg = (over: Record<string, unknown> = {}): AdversaryConfig => {
  const l = compileAdversaryConfig({ ...ADVERSARY_CONFIG, ...over }, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};

describe("adversary declaration (.cdas/adversary.json) is strict, bounded data", () => {
  it("accepts the fixture declaration", () => {
    expect(compileAdversaryConfig(ADVERSARY_CONFIG, "p", null).status).toBe("CONFIGURED");
  });

  it("rejects unknown keys (no way to configure network, image, mounts or other isolation settings)", () => {
    for (const k of ["network", "image", "mounts", "docker", "env", "privileged"])
      expect(compileAdversaryConfig({ ...ADVERSARY_CONFIG, [k]: "x" }, "p", null).status, k).toBe("INVALID");
    const t = { ...ADVERSARY_CONFIG.target, network: "host" };
    expect(compileAdversaryConfig({ ...ADVERSARY_CONFIG, target: t }, "p", null).status).toBe("INVALID");
  });

  it("the target is always `node <relative script>`: other executables, absolute/escaping scripts and code-loading flags are refused", () => {
    const bad = (start: string[]): string[] => compileAdversaryConfig({ ...ADVERSARY_CONFIG, target: { ...ADVERSARY_CONFIG.target, start } }, "p", null).problems;
    expect(bad(["sh", "run.sh"]).join()).toMatch(/must be 'node'/);
    expect(bad(["node", "/etc/x.js"]).length).toBeGreaterThan(0);
    expect(bad(["node", "../x.js"]).length).toBeGreaterThan(0);
    expect(bad(["node", "app.sh"]).length).toBeGreaterThan(0);
    expect(bad(["node", "server.js", "--require=evil.js"]).join()).toMatch(/not allowed/);
    expect(bad(["node", "server.js", "-e"]).join()).toMatch(/not allowed/);
    expect(bad(["node", "server.js", "--inspect=0.0.0.0:9229"]).join()).toMatch(/not allowed/);
  });

  it("cross-references must resolve: principals, state probes, sequences, GET bodies, duplicate ids", () => {
    const base = ADVERSARY_CONFIG;
    const req = (patch: Record<string, unknown>) => ({ ...base, requests: [...base.requests, { id: "x", method: "GET", path: "/x", principal: "alice", effect: "read", ...patch }] });
    expect(compileAdversaryConfig(req({ principal: "nobody" }), "p", null).problems.join()).toMatch(/unknown principal/);
    expect(compileAdversaryConfig(req({ allowed_principals: ["ghost"] }), "p", null).problems.join()).toMatch(/unknown allowed principal/);
    expect(compileAdversaryConfig(req({ body: { a: 1 } }), "p", null).problems.join()).toMatch(/GET must not declare a body/);
    expect(compileAdversaryConfig({ ...base, state_probes: [{ id: "s", request: "transfer" }] }, "p", null).problems.join()).toMatch(/GET with effect 'read'/);
    expect(compileAdversaryConfig({ ...base, sequences: [{ id: "q", steps: ["cart", "missing"] }] }, "p", null).problems.join()).toMatch(/unknown request 'missing'/);
    expect(compileAdversaryConfig({ ...base, requests: [...base.requests, base.requests[0]] }, "p", null).problems.join()).toMatch(/duplicate request id/);
  });

  it("MISSING, malformed, oversized and symlinked files yield no configuration", () => {
    const dir = tempDir("adv-cfg");
    expect(loadAdversaryConfig(dir).status).toBe("MISSING");
    mkdirSync(join(dir, ".cdas"));
    writeFileSync(join(dir, ".cdas", "adversary.json"), "{ nope");
    expect(loadAdversaryConfig(dir).status).toBe("INVALID");
    writeFileSync(join(dir, ".cdas", "adversary.json"), JSON.stringify({ schema: "cdas.adversary_config.v1", pad: "x".repeat(300000) }));
    expect(loadAdversaryConfig(dir).status).toBe("INVALID");
    const dir2 = tempDir("adv-cfg2");
    mkdirSync(join(dir2, ".cdas"));
    writeFileSync(join(dir2, "real.json"), JSON.stringify(ADVERSARY_CONFIG));
    try {
      symlinkSync(join(dir2, "real.json"), join(dir2, ".cdas", "adversary.json"), "file");
      expect(loadAdversaryConfig(dir2).status).toBe("UNREADABLE");
    } catch { /* symlink creation not permitted here */ }
  });

  it("a UTF-8 BOM before the JSON is accepted (same result as without it)", () => {
    const dir = tempDir("adv-cfg-bom");
    mkdirSync(join(dir, ".cdas"));
    const json = Buffer.from(JSON.stringify(ADVERSARY_CONFIG), "utf8");
    writeFileSync(join(dir, ".cdas", "adversary.json"), json);
    const plain = loadAdversaryConfig(dir);
    writeFileSync(join(dir, ".cdas", "adversary.json"), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), json]));
    const bom = loadAdversaryConfig(dir);
    expect(plain.status).toBe("CONFIGURED");
    expect(bom.status).toBe("CONFIGURED");
    expect(bom.problems).toEqual(plain.problems);
    expect(bom.config).toEqual(plain.config);
  });
});

describe("case generation is deterministic and covers the declared families", () => {
  it("same declaration => identical cases in identical order", () => {
    const a = generateCases(cfg()), b = generateCases(cfg());
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(a.cases.length).toBeGreaterThan(40);
    expect(new Set(a.cases.map((c) => c.case_id)).size).toBe(a.cases.length);
  });

  it("emits every implemented family and class, each case carrying its expectation and the right class", () => {
    const g = generateCases(cfg());
    const fam = new Set(g.cases.map((c) => c.family));
    for (const f of ["BASELINE", "TYPE", "NULLABILITY", "BOUNDS", "ENUM", "IDENTITY", "SEQUENCE"]) expect(fam.has(f as never), f).toBe(true);
    const byId = new Map(g.cases.map((c) => [c.case_id, c]));
    expect(byId.get("TYPE:transfer:body/amount:string")).toMatchObject({ test_class: "TYPE_MUTATION", expectation: "MUST_REJECT" });
    expect(byId.get("NULLABILITY:transfer:body/memo:null")).toMatchObject({ test_class: "NULL_MISSING", expectation: "MAY_ACCEPT" });
    expect(byId.get("NULLABILITY:transfer:body/amount:null")).toMatchObject({ expectation: "MUST_REJECT" });
    expect(byId.get("BOUNDS:transfer:body/amount:above_max")?.steps[0]?.body).toContain("\"amount\":1000001");
    expect(byId.get("BOUNDS:transfer:body/amount:at_max")).toMatchObject({ test_class: "BOUNDARY", expectation: "MAY_ACCEPT" });
    expect(byId.get("ENUM:transfer:body/currency:not_in_set")).toMatchObject({ test_class: "NEGATIVE", expectation: "MUST_REJECT" });
    expect(byId.get("ENUM:transfer:body/currency:case_flip")?.steps[0]?.body).toContain("\"usd\"");
    expect(byId.get("IDENTITY:account_a:as:bob")).toMatchObject({ test_class: "PERMISSION", expectation: "MUST_REJECT", principal: "bob" });
    expect(byId.has("IDENTITY:account_a:as:alice")).toBe(false); // an allowed principal is not an identity mutation
    expect(byId.get("SEQUENCE:purchase:without_first")).toMatchObject({ fresh_target: true, expectation: "MUST_REJECT" });
    expect(byId.get("SEQUENCE:purchase:replay_last")?.steps.length).toBe(3);
  });

  it("runs baselines first, then in declaration order (so declared prerequisites run before dependents)", () => {
    const ids = generateCases(cfg()).cases.map((c) => c.case_id);
    const firstNonBaseline = ids.findIndex((i) => !i.startsWith("BASELINE:"));
    expect(ids.slice(0, firstNonBaseline).every((i) => i.startsWith("BASELINE:"))).toBe(true);
    expect(ids.indexOf("BASELINE:cart:baseline")).toBeLessThan(ids.indexOf("BASELINE:checkout:baseline"));
  });

  it("never echoes header values in the preview and reports skipped mutations and truncation explicitly", () => {
    const dir = localApp(false);
    const p = previewCases({ root: dir });
    expect(p.config.bound).toBe(true);
    expect(JSON.stringify(p)).not.toContain("x-user\":");
    expect(p.cases.find((c) => c.case_id === "BASELINE:transfer:baseline")?.wire[0]?.header_names).toEqual(["content-type", "x-user"]);

    const small = generateCases(cfg({ limits: { max_cases: 5 } }));
    expect(small.cases.length).toBe(5);
    expect(small.truncated?.kept).toBe(5);
    expect(small.truncated?.generated).toBeGreaterThan(5);

    const unknownField = cfg({ requests: ADVERSARY_CONFIG.requests.map((r) => r.id === "cart" ? { ...r, fields: [{ pointer: "/nope", type: "string" }] } : r) });
    expect(generateCases(unknownField).skipped.some((s) => s.pointer === "/nope")).toBe(true);
  });

  it("publishes a section 54.6 contract for every strategy and states which test classes are not performed", () => {
    for (const s of STRATEGIES) {
      for (const k of ["id", "applicability", "input_generator", "execution_method", "oracle", "cleanup", "timeout", "resource_limits"] as const) expect(s[k].length, `${s.id}.${k}`).toBeGreaterThan(0);
      expect(s.required_evidence.length).toBeGreaterThan(0);
    }
    expect(TEST_CLASSES).toHaveLength(14);
    // Stage 8D implemented TIMEOUT, RESOURCE_LIMIT and EXPLORATORY; Stage 9b implemented CONCURRENCY: none is left
    expect(Object.keys(UNIMPLEMENTED_CLASSES)).toEqual([]);
  });
});

const obs = (status: number | null, body = "{}", extra: Partial<{ error: string; target_exited: boolean }> = {}) => ({
  status, body, body_bytes: body.length, truncated: false, error: extra.error ?? null, target_exited: extra.target_exited ?? false,
});
const input = (over: Partial<OracleInput>): OracleInput => ({
  expectation: "MUST_REJECT", family: "TYPE", request: { effect: "write", expect_status: [201], protected_values: [], allowed: ["alice"] }, principal: "alice",
  observation: obs(400), state_before: "a", state_after: "a", baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true, ...over,
});

describe("oracles: status alone is never the whole story", () => {
  it("MUST_REJECT: 4xx + unchanged state PASS; 4xx without a probe INCONCLUSIVE; 4xx + changed state FAIL; 2xx/5xx FAIL", () => {
    expect(judge(input({})).verdict).toBe("PASS");
    expect(judge(input({ state_before: null, state_after: null })).verdict).toBe("INCONCLUSIVE");
    expect(judge(input({ state_after: "b" })).reasons[0]).toMatch(/^SIDE_EFFECT_ON_REJECT/);
    expect(judge(input({ observation: obs(201) })).reasons[0]).toMatch(/^INVALID_INPUT_ACCEPTED/);
    expect(judge(input({ observation: obs(500) })).reasons[0]).toMatch(/^SERVER_ERROR/);
  });

  it("a read-only request needs no state probe to accept a rejection", () => {
    const r = { effect: "read" as const, expect_status: [200], protected_values: [], allowed: ["alice"] };
    expect(judge(input({ request: r, state_before: null, state_after: null })).verdict).toBe("PASS");
  });

  it("IDENTITY: a 2xx alone is INCONCLUSIVE; a protected value or a state change is FAIL", () => {
    const r = { effect: "read" as const, expect_status: [200], protected_values: ["TOPSECRET"], allowed: ["alice"] };
    const id = (over: Partial<OracleInput>) => judge(input({ family: "IDENTITY", request: r, principal: "bob", ...over }));
    expect(id({ observation: obs(200, "{\"x\":1}") }).verdict).toBe("INCONCLUSIVE");
    expect(id({ observation: obs(200, "{\"s\":\"TOPSECRET\"}") }).reasons[0]).toMatch(/^DATA_EXPOSURE/);
    expect(id({ observation: obs(403, "{\"m\":\"TOPSECRET is not yours\"}") }).reasons[0]).toMatch(/^DATA_EXPOSURE/);
    expect(id({ observation: obs(200), state_after: "b", request: { ...r, effect: "write" } }).reasons[0]).toMatch(/^UNAUTHORIZED_EFFECT/);
    expect(id({ observation: obs(403) }).verdict).toBe("PASS");
    // The allowed principal may see its own protected value.
    expect(judge(input({ family: "IDENTITY", request: r, principal: "alice", observation: obs(200, "TOPSECRET"), expectation: "SUCCEED" })).verdict).toBe("PASS");
  });

  it("MAY_ACCEPT, REPLAY_NO_EFFECT, SUCCEED and failed baselines", () => {
    expect(judge(input({ expectation: "MAY_ACCEPT", observation: obs(201) })).verdict).toBe("PASS");
    expect(judge(input({ expectation: "MAY_ACCEPT", observation: obs(500) })).verdict).toBe("FAIL");
    expect(judge(input({ expectation: "REPLAY_NO_EFFECT", observation: obs(409) })).verdict).toBe("PASS");
    expect(judge(input({ expectation: "REPLAY_NO_EFFECT", observation: obs(201), state_after: "b" })).reasons[0]).toMatch(/^NOT_IDEMPOTENT/);
    expect(judge(input({ expectation: "REPLAY_NO_EFFECT", state_before: null, state_after: null })).verdict).toBe("INCONCLUSIVE");
    expect(judge(input({ expectation: "SUCCEED", observation: obs(201) })).verdict).toBe("PASS");
    expect(judge(input({ expectation: "SUCCEED", observation: obs(404) })).verdict).toBe("INCONCLUSIVE");
    expect(judge(input({ baseline_ok: false })).verdict).toBe("INCONCLUSIVE");
  });

  it("crashes, transport errors and an unready target are distinguished", () => {
    expect(judge(input({ observation: obs(null, "", { error: "ECONNRESET", target_exited: true }) })).reasons[0]).toMatch(/^SERVER_CRASH/);
    expect(judge(input({ observation: obs(null, "", { error: "TIMEOUT" }) })).verdict).toBe("INCONCLUSIVE");
    expect(judge(input({ target_started: false })).verdict).toBe("NOT_PERFORMED");
    expect(judge(input({ observation: null })).verdict).toBe("NOT_PERFORMED");
  });

  it("state hashes ignore declared pointers and are exact otherwise", () => {
    const a = stateHash(200, JSON.stringify({ items: [1], at: "t1" }), ["/at"]);
    const b = stateHash(200, JSON.stringify({ items: [1], at: "t2" }), ["/at"]);
    const c = stateHash(200, JSON.stringify({ items: [1, 2], at: "t1" }), ["/at"]);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
    expect(stateHash(500, "x", [])).toMatch(/^ERR:/);
  });
});

const caseOf = (r: AdversaryResult, id: string) => {
  const c = r.cases.find((x) => x.case_id === id);
  if (!c) throw new Error(`no case ${id}`);
  return c;
};
// binding fields differ between a plain directory and a Git checkout: the result subject_hash and each baseline record's copy of it
const stripBinding = (r: AdversaryResult): unknown => ({ ...r, subject_hash: null, baselines: r.baselines.map((b) => ({ ...b, subject_hash: null })) });

describe("real Docker: the declared service is started and attacked only inside the verified sandbox", () => {
  dockerIt("a correct service passes every generated case it can be judged on; nothing is FAIL", async () => {
    const root = localApp(false);
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("PERFORMED");
    expect(r.containment).toBe("SANDBOX_DOCKER");
    expect(r.sandbox?.cleanup_verified).toBe(true);
    expect(r.sandbox?.network).toBe("none");
    expect(r.admissible).toBe(true);
    const fails = r.cases.filter((c) => c.verdict === "FAIL");
    expect(fails.map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    // checkout is valid only after a cart exists; on its own isolated target it has no cart, so its baseline is INCONCLUSIVE
    // (the earlier pass depended on another case having run first). The declared precondition lives in the purchase sequence.
    expect(r.cases.filter((c) => c.family === "BASELINE" && c.verdict !== "PASS").map((c) => `${c.case_id}=${c.verdict}`)).toEqual(["BASELINE:checkout:baseline=INCONCLUSIVE"]);
    // Stage 9a: the other allowed principal (bob) runs checkout too, on its own isolated target without a cart, so it is INCONCLUSIVE the same way.
    expect(r.cases.filter((c) => c.verdict === "INCONCLUSIVE").map((c) => c.case_id).sort()).toEqual(["BASELINE:checkout:baseline", "IDENTITY:checkout:as:anon", "IDENTITY:checkout:as_allowed:bob"]);
    expect(caseOf(r, "TYPE:transfer:body/amount:string").verdict).toBe("PASS");
    expect(caseOf(r, "BOUNDS:transfer:body/amount:above_max").verdict).toBe("PASS");
    expect(caseOf(r, "IDENTITY:account_a:as:bob").verdict).toBe("PASS");
    expect(caseOf(r, "SEQUENCE:purchase:without_first").verdict).toBe("PASS");
    expect(caseOf(r, "SEQUENCE:purchase:replay_last").verdict).toBe("PASS");
    expect(caseOf(r, "BOUNDS:transfer:body/amount:above_max").evidence.error_code).toBe("AMOUNT");
    expect(r.summary.by_verdict.PASS).toBeGreaterThan(40);
  });

  dockerIt("a vulnerable service is caught: accepted invalid input, side effect on reject, crash, IDOR, sequence and replay", async () => {
    const root = localApp(true);
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("PERFORMED");
    const why = (id: string): string => caseOf(r, id).reasons[0] ?? "";
    expect(caseOf(r, "TYPE:transfer:body/amount:string").verdict).toBe("FAIL");
    expect(why("TYPE:transfer:body/amount:string")).toMatch(/^INVALID_INPUT_ACCEPTED/);
    expect(why("BOUNDS:transfer:body/amount:above_max")).toMatch(/^INVALID_INPUT_ACCEPTED/);
    expect(why("ENUM:transfer:body/currency:not_in_set")).toMatch(/^INVALID_INPUT_ACCEPTED/);
    expect(why("BOUNDS:transfer:body/amount:below_min")).toMatch(/^SIDE_EFFECT_ON_REJECT/);
    expect(why("NULLABILITY:transfer:body/memo:missing")).toMatch(/^SERVER_CRASH/);
    expect(why("IDENTITY:account_a:as:bob")).toMatch(/^DATA_EXPOSURE/);
    expect(caseOf(r, "IDENTITY:account_a:as:bob").evidence.protected_value_matches).toBe(1);
    expect(why("SEQUENCE:purchase:without_first")).toMatch(/^INVALID_INPUT_ACCEPTED/);
    expect(why("SEQUENCE:purchase:replay_last")).toMatch(/^NOT_IDEMPOTENT/);
    expect(r.summary.by_verdict.FAIL).toBeGreaterThanOrEqual(8);
    // The restart after the crash let later cases still run.
    expect(caseOf(r, "SEQUENCE:purchase:in_order").verdict).toBe("PASS");
    // Protected values are never copied into the result.
    expect(JSON.stringify(r)).not.toContain("acct-secret-A");
  });

  dockerIt("identical content as a plain directory and as a Git checkout gives the same verdicts (GitHub is neither required nor special)", async () => {
    const local = await runAdversary({ root: localApp(true), scratchParent: SCRATCH, families: FAMILIES_8C });
    const git = await runAdversary({ root: gitApp(true), scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(git.status).toBe("PERFORMED");
    expect(local.subject_hash).not.toBe(git.subject_hash);
    expect(JSON.stringify(stripBinding(git))).toBe(JSON.stringify(stripBinding(local)));
  });

  dockerIt("a replay of one case id runs that case with its baseline only", async () => {
    const root = localApp(true);
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, case_ids: ["IDENTITY:account_a:as:bob"] });
    expect(r.cases.map((c) => c.case_id)).toEqual(["BASELINE:account_a:baseline", "IDENTITY:account_a:as:bob"]);
    expect(r.cases[1]!.verdict).toBe("FAIL");
  });

  dockerIt("a target that never becomes ready is NOT_PERFORMED, not a pass", async () => {
    const files = appFiles(false);
    const root = localApp(false);
    writeFileSync(join(root, "server.js"), "setTimeout(() => {}, 60000);\n");
    void files;
    const dir = localApp(false, { adversary: { ...ADVERSARY_CONFIG, target: { ...ADVERSARY_CONFIG.target, startup_timeout_ms: 1500 }, sequences: [], limits: { max_cases: 30 } } });
    writeFileSync(join(dir, "server.js"), "setTimeout(() => {}, 60000);\n");
    const r = await runAdversary({ root: dir, scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("PERFORMED");
    expect(r.cases.every((c) => c.verdict === "NOT_PERFORMED")).toBe(true);
    expect(r.reasons.join()).toMatch(/TARGET_NOT_READY/);
    expect(r.summary.by_verdict.PASS).toBe(0);
  });
});

describe("fail closed without a verified sandbox or declaration (no Docker needed)", () => {
  it("missing declaration: nothing runs", async () => {
    const dir = tempDir("adv-nocfg");
    writeFileSync(join(dir, "x.js"), "1;\n");
    const r = await runAdversary({ root: dir, scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons[0]).toMatch(/ADVERSARY_CONFIG_MISSING/);
    expect(r.admissible).toBe(false);
  });

  it("a sandbox configuration that is present but refused: CONTAINMENT_UNAVAILABLE and every case NOT_PERFORMED", async () => {
    const dir = tempDir("adv-nosb");
    const files = appFiles(false);
    files[".cdas/sandbox.json"] = UNUSABLE_SANDBOX;
    const { write } = await import("../../store/test/helpers.js");
    write(dir, files);
    const r = await runAdversary({ root: dir, scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.containment).toBe("NOT_EXECUTED");
    expect(r.reasons[0]).toMatch(/^CONTAINMENT_UNAVAILABLE/);
    expect(r.cases.length).toBeGreaterThan(0);
    expect(r.cases.every((c) => c.verdict === "NOT_PERFORMED")).toBe(true);
  });

  dockerIt("no sandbox configuration at all: the CDAS default sandbox runs it and says so (never a stop)", async () => {
    const dir = tempDir("adv-defsb");
    const files = appFiles(false);
    delete files[".cdas/sandbox.json"];
    const { write } = await import("../../store/test/helpers.js");
    write(dir, files);
    const r = await runAdversary({ root: dir, scratchParent: SCRATCH, families: ["TYPE"] });
    expect(r.status).toBe("PERFORMED");
    expect(r.containment).toBe("SANDBOX_DOCKER");
    expect(r.reasons.some((x) => x.startsWith("SANDBOX_DEFAULTED"))).toBe(true);
  }, 300_000);

  it("a declared target script that is not in the bound subject is refused", async () => {
    const dir = localApp(false, { adversary: { ...ADVERSARY_CONFIG, target: { ...ADVERSARY_CONFIG.target, start: ["node", "missing.js"] } } });
    const r = await runAdversary({ root: dir, scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons[0]).toMatch(/TARGET_SCRIPT_UNBOUND/);
  });
});
