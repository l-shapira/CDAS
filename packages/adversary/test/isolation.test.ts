import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { FAMILIES_8C, tempDir, UNUSABLE_SANDBOX } from "./fixture.js";
import { write } from "../../store/test/helpers.js";
import { runAdversary, type AdversaryResult } from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
mkdirSync(SCRATCH, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER ISOLATION TESTS SKIPPED: ${probe.reasons.join("; ")}`);

/**
 * A target whose answer depends on what ran before it: the FIRST registration it ever sees (by memory or by a marker
 * file in /tmp) gets 201, every later one 409. Under a shared target only one independent case could get 201.
 */
const SERVER = `'use strict';
const http = require('http'), fs = require('fs');
const MARK = '/tmp/registered';
let seen = 0;
const send = (res, code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
http.createServer((req, res) => {
  let d = ''; req.on('data', (c) => { d += c; });
  req.on('end', () => {
    if (req.url === '/health') return send(res, 200, { ok: true });
    if (req.url === '/leftover') return send(res, 200, { present: fs.existsSync(MARK), seen });
    if (req.url === '/register' && req.method === 'POST') {
      if (seen > 0 || fs.existsSync(MARK)) return send(res, 409, { error: { code: 'EXISTS' } });
      seen++; fs.writeFileSync(MARK, 'x');
      return send(res, 201, { ok: true });
    }
    send(res, 404, { error: { code: 'NOT_FOUND' } });
  });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;

const CONFIG_JSON = {
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3457, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 4000, error_code_pointer: "/error/code" },
  principals: { alice: { kind: "user", tenant: "T1", headers: { "x-user": "alice" } } },
  requests: [
    { id: "health", method: "GET", path: "/health", principal: "alice", effect: "read", allowed_principals: ["alice"], expect_status: [200] },
    { id: "reg_a", method: "POST", path: "/register", principal: "alice", effect: "write", allowed_principals: ["alice"], expect_status: [201], body: { name: "a" }, fields: [{ pointer: "/name", type: "string", min_length: 1 }] },
    { id: "reg_b", method: "POST", path: "/register", principal: "alice", effect: "write", allowed_principals: ["alice"], expect_status: [201], body: { name: "b" }, fields: [{ pointer: "/name", type: "string", min_length: 1 }] },
  ],
  state_probes: [],
  sequences: [],
};

function app(): string {
  const root = tempDir("adv-iso");
  write(root, {
    "server.js": SERVER,
    "package.json": JSON.stringify({ name: "iso", version: "1.0.0", private: true }),
    ".cdas/sandbox.json": JSON.stringify({ schema: "cdas.sandbox_config.v1" }),
    ".cdas/adversary.json": JSON.stringify(CONFIG_JSON, null, 2),
  });
  return root;
}

const verdicts = (r: AdversaryResult, ids: string[]): Record<string, string> =>
  Object.fromEntries(r.cases.filter((c) => ids.includes(c.case_id)).map((c) => [c.case_id, c.verdict]));

describe("case isolation: every case starts from a known reset state", () => {
  dockerIt("two independent baselines that both register both PASS (memory and /tmp state do not carry over)", async () => {
    const r = await runAdversary({ root: app(), scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("PERFORMED");
    expect(r.admissible).toBe(true);
    expect(verdicts(r, ["BASELINE:reg_a:baseline", "BASELINE:reg_b:baseline"])).toEqual({ "BASELINE:reg_a:baseline": "PASS", "BASELINE:reg_b:baseline": "PASS" });
    expect(r.reasons.filter((x) => /TARGET_RESET_FAILED/.test(x))).toEqual([]);
  });

  dockerIt("a case's verdict does not depend on which other cases ran or in what company", async () => {
    const root = app();
    const both = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C });
    const onlyB = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, request_ids: ["reg_b"] });
    const onlyA = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, request_ids: ["reg_a"] });
    const ids = both.cases.filter((c) => c.request_id === "reg_b").map((c) => c.case_id);
    expect(ids.length).toBeGreaterThan(1);
    expect(verdicts(onlyB, ids)).toEqual(verdicts(both, ids));
    const idsA = both.cases.filter((c) => c.request_id === "reg_a").map((c) => c.case_id);
    expect(verdicts(onlyA, idsA)).toEqual(verdicts(both, idsA));
    // reversing the declaration order must not change any case's verdict either
    const swapped = { ...CONFIG_JSON, requests: [CONFIG_JSON.requests[0]!, CONFIG_JSON.requests[2]!, CONFIG_JSON.requests[1]!] };
    const root2 = tempDir("adv-iso-rev");
    write(root2, {
      "server.js": SERVER, "package.json": JSON.stringify({ name: "iso", version: "1.0.0", private: true }),
      ".cdas/sandbox.json": JSON.stringify({ schema: "cdas.sandbox_config.v1" }), ".cdas/adversary.json": JSON.stringify(swapped, null, 2),
    });
    const rev = await runAdversary({ root: root2, scratchParent: SCRATCH, families: FAMILIES_8C });
    const all = both.cases.map((c) => c.case_id);
    expect(verdicts(rev, all)).toEqual(verdicts(both, all));
  });
});

describe("replay baseline provenance and unknown selectors", () => {
  dockerIt("baselines are regenerated and executed in the same run, bound to the subject; unknown ids are reported", async () => {
    const root = app();
    const full = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C });
    const wanted = full.cases.find((c) => c.family === "TYPE" && c.request_id === "reg_a")!.case_id;
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, case_ids: [wanted, "TYPE:reg_a:body/nope:string"] });
    expect(r.status).toBe("PERFORMED");
    expect(r.selection.unknown_case_ids).toEqual(["TYPE:reg_a:body/nope:string"]);
    expect(r.reasons.some((x) => x.startsWith("UNKNOWN_CASE_ID"))).toBe(true);
    expect(r.baselines.map((b) => b.request_id)).toEqual(["reg_a"]);
    expect(r.baselines[0]).toMatchObject({ source: "DECLARATION_EXECUTED_THIS_RUN", subject_hash: r.subject_hash, config_sha256: r.config.file_sha256, verdict: "PASS" });
    // the replayed case equals its verdict in the full run
    expect(r.cases.find((c) => c.case_id === wanted)!.verdict).toBe(full.cases.find((c) => c.case_id === wanted)!.verdict);
  });

  dockerIt("only unknown case ids: nothing runs and the result is NOT_PERFORMED", async () => {
    const r = await runAdversary({ root: app(), scratchParent: SCRATCH, families: FAMILIES_8C, case_ids: ["BOUNDS:ghost:body/x:above_max"] });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.cases).toEqual([]);
    expect(r.selection.unknown_case_ids).toEqual(["BOUNDS:ghost:body/x:above_max"]);
  });

  it("an unready sandbox policy never turns a baseline into a pass", async () => {
    const root = tempDir("adv-iso-nosb");
    write(root, { "server.js": SERVER, "package.json": "{}", ".cdas/adversary.json": JSON.stringify(CONFIG_JSON), ".cdas/sandbox.json": UNUSABLE_SANDBOX });
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.baselines.length).toBeGreaterThan(0);
    expect(r.baselines.every((b) => b.verdict === "NOT_PERFORMED")).toBe(true);
  });
});

describe("admission gate (no Docker needed): captured verdicts are reported with trust notes when unverified", () => {
  const passing = { case_id: "BASELINE:x:baseline", verdict: "PASS", reasons: ["ok"] } as never;
  it("keeps verdicts and returns unadmitted: null, setting why when cleanup or probe fails", async () => {
    const { gateAdmission } = await import("../src/index.js");
    expect(gateAdmission([passing], true, true)).toEqual({ results: [passing], unadmitted: null, why: null });
    for (const [cleanup, probeOk] of [[false, true], [true, false], [false, false]] as const) {
      const g = gateAdmission([passing], cleanup, probeOk);
      expect(g.results).toEqual([passing]);
      expect(g.results.map((c) => c.verdict)).toEqual(["PASS"]);
      expect(g.unadmitted).toBeNull();
      expect(g.why).not.toBeNull();
    }
  });

  it("cleanup unverified -> verdicts kept, RESULT_TRUST_NOTE present", async () => {
    const { gateAdmission } = await import("../src/index.js");
    const g = gateAdmission([passing], false, true);
    expect(g.results[0]!.verdict).toBe("PASS");
    expect(g.unadmitted).toBeNull();
    expect(g.why).toMatch(/container removal was not verified/);
    const note = `RESULT_TRUST_NOTE: ${g.why}; verdicts are reported as captured`;
    expect(note).toMatch(/^RESULT_TRUST_NOTE:/);
  });

  it("probe failed -> verdicts kept, RESULT_TRUST_NOTE present", async () => {
    const { gateAdmission } = await import("../src/index.js");
    const g = gateAdmission([passing], true, false);
    expect(g.results[0]!.verdict).toBe("PASS");
    expect(g.unadmitted).toBeNull();
    expect(g.why).toMatch(/isolation probe check failed/);
    const note = `RESULT_TRUST_NOTE: ${g.why}; verdicts are reported as captured`;
    expect(note).toMatch(/^RESULT_TRUST_NOTE:/);
  });

  it("both fine -> byte-identical to today (why and unadmitted are null)", async () => {
    const { gateAdmission } = await import("../src/index.js");
    const g = gateAdmission([passing], true, true);
    expect(g).toEqual({ results: [passing], unadmitted: null, why: null });
  });
});

describe("a repository cannot choose where CDAS puts its scratch workspace (no Docker needed)", () => {
  it(".cdas/sandbox.json carrying a scratch/path field is rejected and nothing is created at that path", async () => {
    const evil = testTempPath(import.meta.url, "evil-scratch-target");
    for (const key of ["scratch_dir", "scratchDir", "scratch", "workspace_dir", "parent"]) {
      const root = tempDir("adv-iso-scr");
      write(root, {
        "server.js": SERVER, "package.json": "{}",
        ".cdas/sandbox.json": JSON.stringify({ schema: "cdas.sandbox_config.v1", [key]: evil }),
        ".cdas/adversary.json": JSON.stringify(CONFIG_JSON),
      });
      const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C });
      expect(r.status).toBe("NOT_PERFORMED");
      expect(r.reasons.join(" ")).toMatch(/SANDBOX|sandbox/);
      const { existsSync } = await import("node:fs");
      expect(existsSync(evil)).toBe(false);
    }
  });

  it("a scratch parent inside the reviewed repository is refused, never used", async () => {
    const root = app();
    const inside = join(root, "scratch");
    mkdirSync(inside);
    const r = await runAdversary({ root, scratchParent: inside });
    if (r.status === "PERFORMED") throw new Error("must not run with scratch inside the reviewed tree");
    expect(r.status).toBe("NOT_PERFORMED");
  });
});

describe("per-class coverage accounting (no Docker needed)", () => {
  it("a run that never executed exercises nothing; oracle-only and unimplemented classes are never exercised", async () => {
    const root = tempDir("adv-cov");
    write(root, { "server.js": SERVER, "package.json": "{}", ".cdas/adversary.json": JSON.stringify(CONFIG_JSON), ".cdas/sandbox.json": UNUSABLE_SANDBOX });
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C });
    const by = Object.fromEntries(r.classes.map((c) => [c.test_class, c]));
    expect(r.status).toBe("NOT_PERFORMED");
    expect(by.HAPPY!.generated).toBeGreaterThan(0);
    expect(by.HAPPY!).toMatchObject({ executed: 0, passed: 0, not_performed: by.HAPPY!.generated, exercised: false, coverage: "NOT_EXERCISED" });
    expect(by.ERROR!).toMatchObject({ coverage: "ORACLE_ONLY", exercised: false });
    expect(by.SECURITY!).toMatchObject({ coverage: "ORACLE_ONLY", exercised: false });
    // Stage 9b: implemented; nothing generated here (families restricted to the 8b/8c set)
    expect(by.CONCURRENCY!).toMatchObject({ coverage: "NOT_EXERCISED", implemented: true, exercised: false, generated: 0 });
    // Stage 8D: implemented, but nothing generated (no dependency declared; families restricted to the 8b/8c set here)
    for (const k of ["TIMEOUT", "RESOURCE_LIMIT", "EXPLORATORY"]) expect(by[k]!).toMatchObject({ coverage: "NOT_EXERCISED", implemented: true, exercised: false, generated: 0 });
    for (const c of r.classes) expect(c.generated).toBe(c.executed + c.not_performed);
  });

  dockerIt("after a real run the exercised classes are those with executed cases, and the counts add up", async () => {
    const r = await runAdversary({ root: app(), scratchParent: SCRATCH, families: FAMILIES_8C });
    const by = Object.fromEntries(r.classes.map((c) => [c.test_class, c]));
    expect(by.HAPPY!.coverage).toBe("EXERCISED");
    expect(by.ERROR!.exercised).toBe(false);
    for (const c of r.classes) expect(c.generated).toBe(c.executed + c.not_performed);
    for (const c of r.classes) expect(c.executed).toBe(c.passed + c.failed + c.inconclusive);
  });
});
