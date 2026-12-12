import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex } from "@cdas/core";
import { createWorkspace, DEFAULT_SANDBOX, probeSandbox, runInSandbox, type SandboxConfig } from "@cdas/runner";
import { containerEnv } from "@cdas/sensors";
import { classifyCrash, DRIVER_PATH, DRIVER_SOURCE, parseDriverOutput, PLAN_PATH, type DriverGroupResult, type ExitEvidence } from "../src/index.js";

/**
 * Stage 9d step 3 (Docker): the CDAS driver's crash points (kill between steps, kill at a dependency hit), the exit evidence it records
 * per target instance, and the classifier over that evidence. The app crashes on purpose in several ways; nothing here is a verdict.
 */
const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "stage9d\\driver-tests");
mkdirSync(SCRATCH, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9D DRIVER TESTS SKIPPED: ${probe.reasons.join("; ")}`);

const APP = `'use strict';
const http = require('http'), fs = require('fs');
const big = [];
const deep = (n) => deep(n + 1) + 1;
http.createServer((req, res) => {
  const ok = (o) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
  if (req.url === '/ready') return ok({ ready: true });
  if (req.url === '/write') { fs.writeFileSync('/tmp/state.json', JSON.stringify({ n: 7 })); return ok({ wrote: true }); }
  if (req.url === '/read') { let v = null; try { v = JSON.parse(fs.readFileSync('/tmp/state.json', 'utf8')); } catch (e) { v = null; } return ok({ state: v }); }
  if (req.url === '/throw') throw new TypeError('boom from handler');
  if (req.url === '/stack') return ok({ v: deep(0) });
  if (req.url === '/oom') { for (;;) big.push(new Array(100000).fill(big.length)); }
  if (req.url === '/cgoom') { for (;;) big.push(Buffer.alloc(32 * 1024 * 1024, 1)); }
  if (req.url === '/segv') { process.kill(process.pid, 'SIGSEGV'); return; }
  if (req.url === '/dep') { http.get(process.env.PRICE_URL + '/p', (r) => { r.resume(); r.on('end', () => ok({ dep: r.statusCode })); }).on('error', () => ok({ dep: 'error' })); return; }
  ok({ path: req.url });
}).listen(Number(process.env.PORT), '127.0.0.1');
`;

const get = (sid: string, target: string, extra: Record<string, unknown> = {}) => ({ sid, method: "GET", target, headers: {}, body: null, ...extra });
const PLAN = {
  target: { argv: ["node", "app.js"], port: 8080, ready_path: "/ready", startup_timeout_ms: 15000, request_timeout_ms: 15000 },
  dependencies: [{ id: "price", env: "PRICE_URL", port: 9101, ok_status: 200, ok_body: { p: 1 } }],
  groups: [
    { id: "kill", steps: [get("k0", "/write"), { sid: "k1", method: "KILL", target: "", headers: {}, body: null, kill: true }, get("k2", "/read"),
      get("k3", "/dep", { kill_on_dep_hit: "price" }), get("k4", "/read"), get("k5", "/other", { kill_on_dep_hit: "price" }), get("k6", "/ready")] },
    { id: "throw", steps: [get("t0", "/throw"), get("t1", "/ready")] },
    { id: "stack", steps: [get("s0", "/stack"), get("s1", "/ready")] },
    { id: "oom", env: { NODE_OPTIONS: "--max-old-space-size=32" }, steps: [get("o0", "/oom"), get("o1", "/ready")] },
    { id: "segv", steps: [get("v0", "/segv"), get("v1", "/ready")] },
    // outside the V8 heap: the container memory limit (512 MiB, no swap) makes the kernel OOM killer end the target
    { id: "cgoom", steps: [get("c0", "/cgoom"), get("c1", "/ready")] },
  ],
};

const classify = (e: ExitEvidence | undefined) => classifyCrash({
  exit: e ?? null, generator: null, request: null, liveness: { checked: false, live_after: null, latency_ms: null, request_timeout_ms: 15000 },
});

describe("Stage 9d driver crash points and exit evidence (Docker)", () => {
  dockerIt("kill steps restart keeping /tmp; dep-hit kills fire only when the dependency is called; every exit is recorded once with its evidence", async () => {
    const root = mkdtempSync(join(SCRATCH, "app-"));
    writeFileSync(join(root, "app.js"), APP);
    const ws = createWorkspace({
      root, files: [{ path: "app.js", sha256: sha256Hex(APP) }], parent: SCRATCH, name: `ws-${process.hrtime.bigint().toString(36)}`,
      inject: [{ path: DRIVER_PATH, content: DRIVER_SOURCE }, { path: PLAN_PATH, content: JSON.stringify(PLAN) }],
    });
    let groups: DriverGroupResult[];
    try {
      const run = await runInSandbox({ config: CONFIG, workspaceDir: ws.dir, workspaceManifestSha256: ws.manifest_sha256, argv: ["node", `/work/${DRIVER_PATH}`], env: containerEnv({}), timeoutMs: 240_000, maxOutputBytes: 8 * 1024 * 1024 });
      expect(run.outcome, run.reasons.join("; ")).toBe("EXITED");
      const out = parseDriverOutput(run.stdout);
      expect(out !== null && "groups" in out, run.stderr.slice(-500)).toBe(true);
      groups = (out as { groups: DriverGroupResult[] }).groups;
      writeFileSync(join(SCRATCH, "driver-evidence.json"), JSON.stringify(groups, null, 2));
    } finally { ws.destroy(); }
    const g = (id: string) => groups.find((x) => x.id === id)!;
    const step = (gid: string, sid: string) => g(gid).steps.find((s) => s.sid === sid)!;

    // kill between steps: CDAS's SIGKILL took effect, the restart became ready and /tmp survived the restart
    const kill = g("kill");
    expect(kill.started).toBe(true);
    expect(step("kill", "k1")).toMatchObject({ kill: { fired: true, reason: null }, restart: { ready: true }, error: null });
    expect(JSON.parse(step("kill", "k2").body)).toEqual({ state: { n: 7 } });
    // kill at a dependency hit: fired when the app called the stub; not fired for a request that never calls it
    expect(step("kill", "k3")).toMatchObject({ status: null, target_exited: true, dep_kill: { dep: "price", fired: true, exited: true, restart: { ready: true } } });
    expect(JSON.parse(step("kill", "k4").body)).toEqual({ state: { n: 7 } });
    expect(step("kill", "k5")).toMatchObject({ status: 200, target_exited: false, dep_kill: { dep: "price", fired: false, exited: false, restart: null } });
    expect(kill.exits!.map((e) => [e.observed_at, e.phase, e.killed_by_cdas, e.signal])).toEqual([["k1", "kill_step", true, "SIGKILL"], ["k3", "dep_hit", true, "SIGKILL"]]);
    // CDAS kills get no crash label
    for (const e of kill.exits!) expect(classify(e)).toMatchObject({ labels: [], verdict_authority: "NONE", notes: [expect.stringMatching(/^CDAS_KILL/)] });

    // the target's own crashes: one exit each, not killed by CDAS, with its evidence; the next step restarted it
    const only = (id: string): ExitEvidence => { expect(g(id).exits, id).toHaveLength(1); const e = g(id).exits![0]!; expect(e.killed_by_cdas).toBe(false); return e; };
    const ids = (e: ExitEvidence) => classify(e).labels.map((l) => `${l.id}:${l.strength}`);
    const thrown = only("throw");
    expect(thrown.exit_code).toBe(1);
    expect(thrown.stderr_tail).toMatch(/TypeError: boom from handler/);
    expect(ids(thrown)).toEqual(["CRASH-001:CORROBORATED", "CRASH-002:OBSERVED"]);
    expect(ids(only("stack"))).toEqual(["CRASH-002:OBSERVED", "CRASH-004:CORROBORATED"]);
    const oom = only("oom");
    expect(oom.stderr_markers.join("\n")).toMatch(/heap out of memory|Reached heap limit/);
    expect(ids(oom)).toContain("CRASH-003:CORROBORATED");
    expect(oom.oom_source).toMatch(/memory\.events|UNAVAILABLE/);
    const segv = only("segv");
    expect(segv.signal).toBe("SIGSEGV");
    expect(ids(segv)).toEqual(["CRASH-002:OBSERVED", "CRASH-010:INDICATIVE"]);
    const cg = only("cgoom");
    expect([cg.signal, cg.oom_kill_delta! >= 1]).toEqual(["SIGKILL", true]);
    expect(classify(cg).labels.find((l) => l.id === "CRASH-003")).toMatchObject({ strength: "CORROBORATED", signals: expect.arrayContaining([expect.stringMatching(/^OOM_KILL_COUNTER:\+/)]) });
    for (const id of ["throw", "stack", "oom", "segv", "cgoom"]) {
      expect(g(id).restarts, id).toBe(1);
      expect(g(id).steps[1]!.status, id).toBe(200);
    }
  }, 300_000);
});
