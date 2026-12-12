import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { DEFAULT_LIMITS, LimitExceededError } from "@cdas/core";
import type { ScopeDecision } from "@cdas/store";
import {
  builtinRegistry, checkSensorPaths, descendantsOf, fileTimeOf, implicitEnv, isAlive, ESLINT_MANIFEST, eslintAdapter, evaluateApplicability, runProcess, SensorRegistry,
  SensorRegistryError, TSC_MANIFEST, tscAdapter,
} from "../src/index.js";
import { bind, ENV, MODE, repo, SCOPE, tempDir } from "./fixture.js";

const node = (code: string, over: { timeoutMs?: number; maxOutputBytes?: number; env?: Record<string, string> } = {}) =>
  runProcess({ file: process.execPath, args: ["-e", code], cwd: tempDir("run"), env: over.env ?? ENV,
    timeoutMs: over.timeoutMs ?? 20_000, maxOutputBytes: over.maxOutputBytes ?? 1_000_000 });

describe("sensor manifest + registry (row 1)", () => {
  it("accepts the built-ins and hashes them stably", () => {
    expect(builtinRegistry().ids()).toEqual(["cdas.node.eslint", "cdas.node.tsc", "cdas.python.syntax"]);
    expect(builtinRegistry().kind("cdas.python.syntax")).toBe("IN_PROCESS");
    expect(builtinRegistry().hash()).toBe(builtinRegistry().hash());
  });
  it("rejects non-deterministic kinds, pattern config paths, duplicates, mismatched adapters and unknown ids", () => {
    expect(() => new SensorRegistry([{ manifest: { ...ESLINT_MANIFEST, kind: "llm" }, adapter: eslintAdapter }])).toThrow(SensorRegistryError);
    expect(() => new SensorRegistry([{ manifest: { ...ESLINT_MANIFEST, config: { any_of: ["*.config.js"] } }, adapter: eslintAdapter }])).toThrow(/concrete/);
    expect(() => new SensorRegistry([{ manifest: ESLINT_MANIFEST, adapter: eslintAdapter }, { manifest: ESLINT_MANIFEST, adapter: eslintAdapter }])).toThrow(/duplicate/);
    expect(() => new SensorRegistry([{ manifest: TSC_MANIFEST, adapter: eslintAdapter }])).toThrow(/paired/);
    expect(() => builtinRegistry().manifest("cdas.nope")).toThrow(/unknown sensor/);
  });
  it("alerts on an excessive output cap instead of accepting it", () => {
    const big = { ...ESLINT_MANIFEST, max_output_bytes: DEFAULT_LIMITS.maxEvidenceFileBytes + 1 };
    expect(() => new SensorRegistry([{ manifest: big, adapter: eslintAdapter }])).toThrow(LimitExceededError);
  });
});

describe("process runner (row 2)", () => {
  it("captures exit code and output, with only the given environment", async () => {
    const r = await node("process.stdout.write(JSON.stringify(Object.keys(process.env).sort())); process.exit(3)");
    expect(r.outcome).toBe("EXITED");
    expect(r.exit_code).toBe(3);
    expect(JSON.parse(r.stdout)).toEqual(Object.keys(ENV).sort());
  });
  it("refuses an environment the child would silently extend (Windows/libuv inheritance)", async () => {
    expect(implicitEnv({ PATH: "x" }, "win32", { Path: "p", USERPROFILE: "u" })).toEqual(["USERPROFILE"]);
    expect(implicitEnv({}, "linux", { PATH: "p" })).toEqual([]);
    if (process.platform === "win32") expect(() => runProcess({ file: process.execPath, args: [], cwd: tempDir("run"), env: {}, timeoutMs: 1000, maxOutputBytes: 10 })).toThrow(/silently inherit/);
  });
  it("kills on timeout", async () => {
    const r = await node("setTimeout(() => {}, 60000)", { timeoutMs: 300 });
    expect(r).toMatchObject({ outcome: "TIMEOUT", exit_code: null });
    expect(r.containment).toMatchObject({ trigger: "TIMEOUT", verified: true });
  }, 20_000);

  it.each([["attached", false], ["detached", true]])("on timeout terminates the whole tree, including a %s grandchild, and verifies it", async (_n, detached) => {
    const r = await node(`const { spawn } = require("child_process");
const g = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { detached: ${detached}, stdio: "inherit", windowsHide: true });
process.stdout.write("GRANDCHILD " + g.pid + "\\n");
setInterval(() => {}, 1000);`, { timeoutMs: 3000 });
    const pid = Number(/GRANDCHILD (\d+)/.exec(r.stdout)![1]);
    expect(r.outcome).toBe("TIMEOUT");
    expect(r.containment).toMatchObject({ trigger: "TIMEOUT", verified: true, survivors: 0 });
    expect(r.containment!.descendants).toBeGreaterThanOrEqual(1);
    expect(isAlive(pid)).toBe(false);
  }, 30_000);

  it("finds an orphan whose parent already exited, and a pipe-holding orphan forces a timeout and is killed", async () => {
    const r = await node(`const { spawn } = require("child_process");
const g = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { detached: true, stdio: "inherit", windowsHide: true });
process.stdout.write("GRANDCHILD " + g.pid + "\\n");
g.unref(); process.exit(0);`, { timeoutMs: 3000 });
    const pid = Number(/GRANDCHILD (\d+)/.exec(r.stdout)![1]);
    expect(r.outcome).toBe("TIMEOUT"); // the orphan held stdout open, so the run never completed
    expect(r.containment).toMatchObject({ verified: true, descendants: 1 });
    expect(isAlive(pid)).toBe(false);
  }, 30_000);

  it("descendant discovery never adopts children of a process that reused the root's pid", () => {
    const procs = [
      { pid: 10, ppid: 1, created: 500n }, // impostor: reused root pid 10 after the root exited
      { pid: 11, ppid: 10, created: 100n }, // our orphan (created before the impostor)
      { pid: 12, ppid: 10, created: 600n }, // the impostor's child
      { pid: 13, ppid: 11, created: 150n }, // our grandchild
      { pid: 14, ppid: 11, created: 50n }, // created before pid 11 existed: pid 11 was reused; not ours
    ];
    expect(descendantsOf(10, false, procs)).toEqual([11, 13]);
    expect(descendantsOf(10, true, procs)).toEqual([11, 12, 13]);
  });
  it("descendant discovery never adopts a process created outside the root's lifetime (the root's pid was reused and that holder is gone too)", () => {
    // Root 20 lived 1000..2000 and exited; no process holds pid 20 now, but orphans of earlier/later pid-20 holders remain.
    const procs = [
      { pid: 21, ppid: 20, created: 1500n }, // ours
      { pid: 22, ppid: 21, created: 2500n }, // our orphan's child, created after the root exited: still ours
      { pid: 23, ppid: 20, created: 400n }, // orphan of an earlier pid-20 holder
      { pid: 24, ppid: 20, created: 2600n }, // child of a later pid-20 holder that has exited
      { pid: 25, ppid: 24, created: 2700n },
    ];
    expect(descendantsOf(20, false, procs)).toEqual([21, 22, 23, 24, 25]); // without a lifetime: the pre-fix behaviour
    const outside: { pid: number }[] = [];
    expect(descendantsOf(20, false, procs, { from: 1000n, to: 2000n }, outside as never)).toEqual([21, 22]);
    expect(outside.map((p) => p.pid)).toEqual([23, 24]);
    expect(descendantsOf(20, true, procs, { from: 1000n, to: null })).toEqual([21, 22, 24, 25]);
  });
  it("lifetime FILETIMEs are on the Windows epoch", () => {
    expect(fileTimeOf(0)).toBe(116444736000000000n);
  });
  it("kills on output overflow instead of truncating", async () => {
    const r = await node("process.stdout.write('x'.repeat(100000)); setTimeout(() => {}, 60000)", { maxOutputBytes: 1000 });
    expect(r.outcome).toBe("OUTPUT_LIMIT");
    expect(r.stdout).toBe("");
  });
  it("reports a missing executable as SPAWN_ERROR", async () => {
    const r = await runProcess({ file: testTempPath(import.meta.url, "no-such-tool.exe"), args: [], cwd: tempDir("run"), env: ENV, timeoutMs: 5000, maxOutputBytes: 1000 });
    expect(r).toMatchObject({ outcome: "SPAWN_ERROR", error: "ENOENT" });
  });
});

describe("applicability engine (row 5)", () => {
  it("gives deterministic NOT_APPLICABLE, NOT_PERFORMED and APPLICABLE answers", () => {
    const root = repo({ "README.md": "x\n" }, []);
    const b = bind(root);
    expect(evaluateApplicability(TSC_MANIFEST, b, MODE)).toEqual({ kind: "NOT_APPLICABLE",
      reasons: ["no bound file matches include [**/*.ts, **/*.mts, **/*.cts, **/*.tsx] minus exclude []; 2 bound file(s) examined"] });

    const ts = repo({ "src/a.ts": "export const a = 1;\n", "src/b.js": "x\n" }, []);
    const tb = bind(ts);
    expect(evaluateApplicability(TSC_MANIFEST, tb, "SOURCE_ONLY")).toMatchObject({ kind: "NOT_PERFORMED", reasons: [expect.stringMatching(/SOURCE_ONLY does not permit/)] });
    expect(evaluateApplicability(TSC_MANIFEST, tb, MODE)).toMatchObject({ kind: "NOT_PERFORMED", reasons: [expect.stringMatching(/^missing configuration: none of \[tsconfig.json\]/)] });

    const ok = repo({ "src/a.ts": "export const a = 1;\n", "tsconfig.json": "{}\n" }, []);
    expect(evaluateApplicability(TSC_MANIFEST, bind(ok), MODE)).toEqual({ kind: "APPLICABLE", targets: ["src/a.ts"], config: "tsconfig.json" });
  });
  it("does not see configuration outside the scope", () => {
    const root = repo({ "src/a.ts": "export const a = 1;\n", "tsconfig.json": "{}\n" }, []);
    const b = bind(root, builtinRegistry(), { scope: { ...SCOPE, deny: ["tsconfig.json"] } });
    expect(evaluateApplicability(TSC_MANIFEST, b, MODE).kind).toBe("NOT_PERFORMED");
  });
});

describe("scope rule for sensor arguments (row 6)", () => {
  const root = repo({ "src/a.ts": "x\n", "secret/k.ts": "x\n" }, []);
  const scope = { allow: ["src/"], deny: [], tools: ["typescript"] };
  it("refuses patterns, options, absolute and non-normalized paths, and denied paths", () => {
    const v = checkSensorPaths(root, scope, "typescript",
      ["src/a.ts", "src/*.ts", "src/{a,b}.ts", "--plugin=x", "/etc/passwd", "C:/x.ts", "src\\a.ts", "src/../secret/k.ts", "./src/a.ts", "secret/k.ts"]);
    expect(v).toEqual([
      '"src/*.ts": pattern argument refused (concrete paths only)',
      '"src/{a,b}.ts": pattern argument refused (concrete paths only)',
      '"--plugin=x": option-like path refused',
      '"/etc/passwd": not a root-relative posix path',
      '"C:/x.ts": not a root-relative posix path',
      '"src\\\\a.ts": not a root-relative posix path',
      '"src/../secret/k.ts": non-normalized path segment',
      '"./src/a.ts": non-normalized path segment',
      '"secret/k.ts": DENY (default: no allow pattern matched)',
    ]);
  });
  it("routes every concrete path through the supplied (audited) access check", () => {
    const seen: string[] = [];
    const access = (t: string, tool: string): ScopeDecision => { seen.push(`${tool}:${t}`); return { decision: "DENY", path: t, tool, rule: "test", reason: "audited deny" }; };
    expect(checkSensorPaths(root, scope, "typescript", ["src/a.ts"], DEFAULT_LIMITS, access)).toEqual(['"src/a.ts": DENY (test: audited deny)']);
    expect(seen).toEqual(["typescript:src/a.ts"]);
  });
  it("keeps adapters from passing patterns: eslint ends options with --, tsc takes only the config path", () => {
    expect(eslintAdapter.args(ESLINT_MANIFEST, "eslint.config.mjs", ["-x.js"])).toEqual(["--config", "eslint.config.mjs", "--format", "json", "--max-warnings", "0", "--", "-x.js"]);
    expect(tscAdapter.args(TSC_MANIFEST, "tsconfig.json", ["src/a.ts"])).toEqual(["--noEmit", "--pretty", "false", "--listFiles", "--project", "tsconfig.json"]);
  });
});
