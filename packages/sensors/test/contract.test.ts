import { describe, expect, it } from "vitest";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assertDeterministic } from "@cdas/core";
import {
  assessResult, builtinRegistry, CONTAINMENT_UNAVAILABLE, ESLINT_MANIFEST, eslintAdapter, isAlive, runSensor, SensorRegistry, sensorGate,
  TSC_MANIFEST, tscAdapter, writeSensorEvidence, type AccessCheck, type SensorResult,
} from "../src/index.js";
// Internal, not exported by the package: executes CDAS-owned fixture tools without containment, for testing only.
import { executeSensorUnsandboxed } from "../src/unsandboxed.js";
import { processTrust } from "../src/interpret.js";
import type { ProcessResult } from "../src/runner.js";
import type { SourceBinding } from "@cdas/store";
import { bind, ESLINT_CONFIG, fakeTool, git, MODE, repo, SCOPE, tempDir, TSCONFIG } from "./fixture.js";

const reg = builtinRegistry();
type Mode = Parameters<typeof runSensor>[2]["mode"];
const run = async (root: string, id: string, b = bind(root), mode: Mode = MODE) =>
  (await executeSensorUnsandboxed(reg, id, { root, binding: b, mode })).result;

const CLEAN = {
  "eslint.config.mjs": ESLINT_CONFIG, "tsconfig.json": TSCONFIG,
  "src/a.ts": "export const a: number = 1;\n", "src/b.js": "export const b = 2;\n",
};
const ESLINT = "cdas.node.eslint";
const TSC = "cdas.node.tsc";
const PY = "cdas.python.syntax";
/** The required in-process Python sensor runs without a sandbox; on these node-only fixtures it is NOT_APPLICABLE. */
const py = async (root: string, b: SourceBinding) => (await runSensor(reg, PY, { root, binding: b, mode: MODE })).result;

describe("real tools against fixture repos", () => {
  it("PASS on a clean repo, with full evidence (contract items 2, 3), yet inadmissible at the gate", async () => {
    const root = repo(CLEAN);
    const b = bind(root);
    for (const id of [ESLINT, TSC]) {
      const r = await run(root, id, b);
      expect(r.status, r.reasons.join("\n")).toBe("PASS");
      expect(r.rule_ids.length).toBe(1);
      expect(r.subject_hash).toBe(b.subject_hash);
      expect(r.tool).toMatchObject({ version: expect.stringMatching(/^\d/), runtime: `node ${process.version}` });
      expect(r.configuration?.path).toBe(id === ESLINT ? "eslint.config.mjs" : "tsconfig.json");
      expect(r.invocations).toHaveLength(1);
      expect(r.invocations[0]!.argv[0]).toBe("node");
      expect(r.invocations[0]!.containment).toMatchObject({ trigger: "EXIT", descendants: 0, verified: true });
      expect(r.containment).toBe("NONE");
      expect(Object.keys(r.deps)).toContain("file:src/a.ts");
    }
    const gate = sensorGate(reg, [await run(root, ESLINT, b), await run(root, TSC, b), await py(root, b)], b);
    expect(gate).toMatchObject({ clean: false, failing: [] });
    expect(gate.blockers).toEqual([
      "cdas.node.eslint: PASS is inadmissible: produced with containment NONE; only sandboxed execution (Stage 8) can establish PASS",
      "cdas.node.tsc: PASS is inadmissible: produced with containment NONE; only sandboxed execution (Stage 8) can establish PASS",
    ]);
  }, 60_000);

  it("FAIL with exact locations; warnings fail at fail_on=warning; suppressions are recorded", async () => {
    const root = repo({ ...CLEAN,
      "src/a.ts": "export const a: number = 'x';\n",
      "src/b.js": "const unused = 1;\nconsole.log(2);\n// eslint-disable-next-line no-unused-vars\nconst quiet = 3;\n" });
    const lint = await run(root, ESLINT);
    expect(lint.status).toBe("FAIL");
    expect(lint.observations.map((o) => [o.rule, o.severity, o.location?.path, o.location?.line])).toEqual([
      ["no-unused-vars", "error", "src/b.js", 1], ["no-console", "warning", "src/b.js", 2], ["no-unused-vars", "suppressed", "src/b.js", 4]]);
    const types = await run(root, TSC);
    expect(types.status).toBe("FAIL");
    expect(types.observations).toEqual([{ rule: "TS2322", severity: "error", message: "Type 'string' is not assignable to type 'number'.",
      location: { path: "src/a.ts", line: 1, column: 14 } }]);
    const gate = sensorGate(reg, [lint, types], bind(root));
    expect(gate.clean).toBe(false);
    expect(gate.failing).toHaveLength(2);
  }, 60_000);

  it("never counts an unanalyzed file as clean", async () => {
    const root = repo({ ...CLEAN, "eslint.config.mjs": 'export default [{ ignores: ["src/b.js"] }];\n', "src/c.ts": "export const c = 1;\n",
      "tsconfig.json": '{ "compilerOptions": { "noEmit": true, "types": [] }, "files": ["src/a.ts"] }\n' });
    const lint = await run(root, ESLINT);
    expect(lint.status).toBe("INCONCLUSIVE");
    expect(lint.reasons).toContainEqual(expect.stringMatching(/^src\/b\.js: not analyzed: File ignored/));
    const types = await run(root, TSC);
    expect(types.status).toBe("INCONCLUSIVE");
    expect(types.reasons[0]).toBe("1 target(s) not compiled by the project: src/c.ts");
  }, 60_000);

  it("is deterministic: same subject, config, tools and env give byte-identical results (contract item 1)", async () => {
    const root = repo({ ...CLEAN, "src/b.js": "const unused = 1;\n" });
    const b = bind(root);
    await assertDeterministic(async () => [await run(root, ESLINT, b), await run(root, TSC, b)]);
  }, 60_000);

  it("writes evidence immutably and verifies it by read-back", async () => {
    const root = repo(CLEAN);
    const r = await executeSensorUnsandboxed(reg, TSC, { root, binding: bind(root), mode: MODE });
    const dir = tempDir("evidence");
    const written = writeSensorEvidence(dir, r);
    expect(written.map((w) => w.path.slice(dir.length + 1))).toEqual(["cdas.node.tsc.1.stdout.txt", "cdas.node.tsc.1.stderr.txt", "cdas.node.tsc.result.json"]);
    expect(readFileSync(join(dir, "cdas.node.tsc.1.stdout.txt"), "utf8")).toBe(r.outputs[0]!.stdout);
    expect(() => writeSensorEvidence(dir, r)).toThrow(/EEXIST/);
  }, 60_000);
});

/* Contract item 6: missing tool, missing configuration, timeout, malformed output, nonzero exit. None may PASS. */

const FAKES: Record<string, { pkg: string; bin: string }> = { [ESLINT]: { pkg: "eslint", bin: "eslint" }, [TSC]: { pkg: "typescript", bin: "tsc" } };
const fast = (m: typeof ESLINT_MANIFEST) => ({ ...m, timeout_ms: 1500 });
/**
 * ONLY for tests whose subject is the timeout itself. A fake tool is a real `node` child process: its start-up time depends
 * on machine load, so under CPU contention (a full parallel suite on Windows) a 1500 ms budget can expire before a
 * perfectly valid fake has written its output. That turned "inconsistent exit" / "tool error" assertions into "timed out"
 * (reproduced 2026-10-11 with CPU burners; see docs/stage-07-regression-validation.md). Every other fake-tool test uses
 * `roomyReg`, whose timeout cannot be reached by a fake that exits immediately.
 */
const fastReg = new SensorRegistry([{ manifest: fast(ESLINT_MANIFEST), adapter: eslintAdapter }, { manifest: fast(TSC_MANIFEST), adapter: tscAdapter }]);
const roomy = (m: typeof ESLINT_MANIFEST) => ({ ...m, timeout_ms: 120_000 });
// These cases run real tools; 20 s was hit on a loaded machine, a different case each run (tofix A9).
const REAL_TOOL_MS = 120_000;
const roomyReg = new SensorRegistry([{ manifest: roomy(ESLINT_MANIFEST), adapter: eslintAdapter }, { manifest: roomy(TSC_MANIFEST), adapter: tscAdapter }]);

interface Ran { r: SensorResult; b: SourceBinding; registry: SensorRegistry }

async function ran(registry: SensorRegistry, id: string, root: string, b = bind(root, registry), mode: Mode = MODE, access?: AccessCheck): Promise<Ran> {
  const ctx = access ? { root, binding: b, mode, access } : { root, binding: b, mode };
  return { r: (await executeSensorUnsandboxed(registry, id, ctx)).result, b, registry };
}

async function withFake(id: string, script: string, registry: SensorRegistry = roomyReg): Promise<Ran> {
  const root = repo(CLEAN, []);
  fakeTool(root, FAKES[id]!.pkg, FAKES[id]!.bin, script);
  return ran(registry, id, root);
}

const ECHO_TARGETS = `const args = process.argv.slice(process.argv.indexOf("--") + 1);
process.stdout.write(JSON.stringify(args.map((f) => ({ filePath: require("path").resolve(f), messages: [{ ruleId: "x", severity: 2, message: "m", line: 1, column: 1 }], errorCount: 1, warningCount: 0, fatalErrorCount: 0 }))));
process.exitCode = 1;`;

/**
 * INCONCLUSIVE with the adapter's "inconsistent exit" reason; or, only when the host was too starved for the cleanup
 * listing to finish, INCONCLUSIVE with the explicit "cleanup not verified ... process listing failed" reason (the adapter
 * then does not interpret the output: see "an unverified process-tree cleanup withholds interpretation" below). Never PASS,
 * never an unrelated reason, never a timeout.
 */
function expectInconsistentOrUnverifiedCleanup(r: SensorResult): void {
  expect(r.status).toBe("INCONCLUSIVE");
  const text = r.reasons.join(" | ");
  if (/process-tree cleanup not verified/.test(text)) {
    expect(text).toMatch(/process listing failed: spawnSync .*powershell.exe ETIMEDOUT/);
    expect(text).not.toMatch(/inconsistent/);
  } else {
    expect(text).toMatch(/inconsistent/);
  }
  expect(text).not.toMatch(/timed out after/);
}

describe.each([ESLINT, TSC])("sensor contract failure modes: %s", (id) => {
  const expectBlocked = ({ r, b, registry }: Ran, status: string, reason: RegExp) => {
    expect(r.status).toBe(status);
    const text = r.reasons.join(" | ");
    // A fake tool run is followed by the real cleanup sweep. When the host is starved enough that the sweep's process
    // listing itself times out, the adapter (by design) does not interpret the output and the only reason is the explicit
    // cleanup one; the status is still INCONCLUSIVE and the gate still blocks. That is accepted for INCONCLUSIVE expectations
    // only, and only in exactly that form; see "an unverified process-tree cleanup withholds interpretation" below.
    const sweepStarved = status === "INCONCLUSIVE" && !/timed out after/.test(reason.source) &&
      /process-tree cleanup not verified \(win32-tree, EXIT\): process listing failed: spawnSync .*powershell\.exe ETIMEDOUT/.test(text);
    if (!sweepStarved) expect(text).toMatch(reason);
    const g = sensorGate(registry, [r], b);
    expect(g.clean).toBe(false);
    expect(g.blockers.some((l) => l.startsWith(`${id}: ${status}`))).toBe(true);
  };

  it("missing tool → NOT_PERFORMED", async () => {
    expectBlocked(await ran(roomyReg, id, repo(CLEAN, [])), "NOT_PERFORMED", /^missing tool: .* is not installed in the reviewed repo/);
  });

  it("missing configuration → NOT_PERFORMED", async () => {
    const files: Record<string, string> = { ...CLEAN };
    delete files[id === ESLINT ? "eslint.config.mjs" : "tsconfig.json"];
    expectBlocked(await ran(reg, id, repo(files)), "NOT_PERFORMED", /^missing configuration/);
  });

  it("timeout → INCONCLUSIVE", async () => {
    expectBlocked(await withFake(id, "setTimeout(() => {}, 60000);", fastReg), "INCONCLUSIVE", /timed out after 1500 ms/);
  }, REAL_TOOL_MS);

  it("the timeout budget alone decides the reason: an otherwise-inconsistent fake that outlives the budget is a timeout, not an inconsistent exit", async () => {
    // Deterministic form of the 2026-10-11 reproduction: the same script that yields "inconsistent" with a roomy budget
    // yields "timed out" when the budget is exhausted before it writes (here by sleeping, not by machine load).
    const slow = (ms: number): string => id === ESLINT
      ? `const args = process.argv.slice(process.argv.indexOf('--') + 1); setTimeout(() => { process.stdout.write(JSON.stringify(args.map((f) => ({ filePath: require('path').resolve(f), messages: [], errorCount: 0, warningCount: 0, fatalErrorCount: 0 })))); process.exitCode = 1; }, ${ms});`
      : `setTimeout(() => { process.exitCode = 2; }, ${ms});`;
    const starved = await withFake(id, slow(30_000), fastReg);
    expect(starved.r.status).toBe("INCONCLUSIVE");
    expect(starved.r.reasons[0]).toMatch(/timed out after 1500 ms/);
    expect(starved.r.reasons.join(" ")).not.toMatch(/inconsistent/);
    const fed = await withFake(id, slow(0));
    expect(fed.r.status).toBe("INCONCLUSIVE");
    expectInconsistentOrUnverifiedCleanup(fed.r);
  }, 60_000);

  it("fake-tool tests that are not about timeouts run with a budget far above any start-up delay", () => {
    for (const m of [ESLINT, TSC]) {
      expect(roomyReg.manifest(m).timeout_ms).toBeGreaterThanOrEqual(60_000);
      expect(fastReg.manifest(m).timeout_ms).toBe(1500);
    }
  });

  it("malformed output → INCONCLUSIVE", async () => {
    expectBlocked(await withFake(id, "process.stdout.write('<<garbage>>'); process.exitCode = 1;"), "INCONCLUSIVE", /malformed (eslint|tsc) output/);
  }, REAL_TOOL_MS);

  it("nonzero tool-error exit → INCONCLUSIVE", async () => {
    expectBlocked(await withFake(id, "process.stderr.write('boom'); process.exitCode = 3;"), "INCONCLUSIVE", /exited 3 \(tool error.*\): boom/);
  }, REAL_TOOL_MS);

  it("clean-looking output with a failure exit code → INCONCLUSIVE, never PASS", async () => {
    const quiet = id === ESLINT
      ? "const args = process.argv.slice(process.argv.indexOf('--') + 1); process.stdout.write(JSON.stringify(args.map((f) => ({ filePath: require('path').resolve(f), messages: [], errorCount: 0, warningCount: 0, fatalErrorCount: 0 })))); process.exitCode = 1;"
      : "process.exitCode = 2;";
    expectBlocked(await withFake(id, quiet), "INCONCLUSIVE", /inconsistent/);
  }, REAL_TOOL_MS);

  it("SOURCE_ONLY mode → NOT_PERFORMED (the tool would execute repo code)", async () => {
    const root = repo(CLEAN);
    expectBlocked(await ran(reg, id, root, bind(root), "SOURCE_ONLY"), "NOT_PERFORMED", /SOURCE_ONLY does not permit/);
  });

  it("scope violation → NOT_PERFORMED (denied target via audited check, tool not allowlisted)", async () => {
    const root = repo(CLEAN);
    const target = id === ESLINT ? "src/b.js" : "src/a.ts";
    const access: AccessCheck = (t, tool) => ({ decision: t === target ? "DENY" : "ALLOW", path: t, tool, rule: "deny:test", reason: "denied" });
    expectBlocked(await ran(reg, id, root, bind(root), MODE, access), "NOT_PERFORMED", new RegExp(`scope violation: "${target}": DENY`));
    expectBlocked(await ran(reg, id, root, bind(root, reg, { scope: { ...SCOPE, tools: [] } })), "NOT_PERFORMED", /not in the scope tool allowlist/);
  });

  it("tool version not bound into the subject → NOT_PERFORMED", async () => {
    const root = repo(CLEAN);
    expectBlocked(await ran(reg, id, root, bind(root, reg, { tools: [{ name: "node", version: process.version }] })), "NOT_PERFORMED", /^tool not bound/);
  });
});

it("eslint fake that echoes targets proves batching keeps every target", async () => {
  const many: Record<string, string> = { ...CLEAN };
  for (let i = 0; i < 600; i++) many[`src/deeply/nested/directory/for/argv/length/file-${String(i).padStart(4, "0")}.js`] = "x\n";
  const root = repo(many, []);
  fakeTool(root, "eslint", "eslint", ECHO_TARGETS);
  const { r } = await ran(roomyReg, ESLINT, root);
  expect(r.invocations.length).toBeGreaterThan(1);
  expect(r.status).toBe("FAIL");
  expect(new Set(r.observations.map((o) => o.location!.path))).toEqual(new Set(r.targets));
}, 240_000);

describe("freshness (contract item 5)", () => {
  it("evidence from an older revision cannot establish the status of a newer one", async () => {
    const root = repo(CLEAN);
    const old = bind(root);
    const pass = await run(root, TSC, old);
    expect(pass.status).toBe("PASS");
    writeFileSync(join(root, "src/a.ts"), "export const a: number = 2;\n");
    git(root, "commit", "-qam", "change");
    const now = bind(root);
    const a = assessResult(reg, pass, now);
    expect(a).toMatchObject({ status: "NOT_PERFORMED", stale: true });
    expect(a.reasons).toContain("stale: file:src/a.ts changed");
    expect(sensorGate(reg, [pass, await run(root, ESLINT, now)], now)).toMatchObject({ clean: false, phase_status: "INSUFFICIENT" });
  }, 60_000);

  it("refuses to run when the working tree no longer matches the binding", async () => {
    const root = repo(CLEAN);
    const b = bind(root);
    writeFileSync(join(root, "src/a.ts"), "export const a = 'edited after binding';\n");
    const r = await run(root, TSC, b);
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons).toEqual(["working tree differs from the bound subject: src/a.ts"]);
  });

  it("a changed manifest invalidates its old results", async () => {
    const root = repo(CLEAN);
    const b = bind(root);
    const r = await run(root, TSC, b);
    const changed = new SensorRegistry([{ manifest: { ...TSC_MANIFEST, version: "2" }, adapter: tscAdapter }]);
    expect(assessResult(changed, r, b).reasons).toEqual(["stale: sensor manifest changed since this result was produced"]);
  }, 60_000);
});

describe("gate (contract item 4)", () => {
  it("a required sensor with no result blocks; optional ones are reported, not hidden", async () => {
    const root = repo({ "README.md": "x\n" }, []);
    const b = bind(root);
    expect(sensorGate(reg, [], b)).toMatchObject({ clean: false, phase_status: "INSUFFICIENT",
      blockers: ["cdas.node.eslint: NOT_PERFORMED: no result recorded", "cdas.node.tsc: NOT_PERFORMED: no result recorded", "cdas.python.syntax: NOT_PERFORMED: no result recorded"] });
    const na = [await run(root, ESLINT, b), await run(root, TSC, b), await py(root, b)];
    expect(na.map((r) => r.status)).toEqual(["NOT_APPLICABLE", "NOT_APPLICABLE", "NOT_APPLICABLE"]);
    expect(sensorGate(reg, na, b).clean).toBe(true);
    expect(sensorGate(reg, [...na, na[0]!], b).blockers).toEqual(["cdas.node.eslint: 2 results for one sensor (ambiguous)"]);

    const optional = new SensorRegistry([{ manifest: { ...TSC_MANIFEST, required: false }, adapter: tscAdapter }]);
    const ts = repo({ "src/a.ts": "x\n" }, []);
    const tb = bind(ts, optional);
    const g = sensorGate(optional, [(await runSensor(optional, TSC, { root: ts, binding: tb, mode: MODE })).result], tb);
    expect(g).toMatchObject({ clean: true, blockers: [] });
    expect(g.advisory).toEqual([expect.stringMatching(/^cdas.node.tsc: NOT_PERFORMED: missing configuration/)]);
  });
});

describe("runSensor fails closed: no repository code runs before the Stage 8 sandbox", () => {
  it("refuses to execute, with a stable reason, and blocks the gate", async () => {
    const root = repo(CLEAN, []);
    // Fake tools that would leave a marker if they were ever executed.
    const marker = (n: string) => `require("fs").writeFileSync(require("path").join(process.cwd(), "EXECUTED-${n}"), "x");`;
    fakeTool(root, "eslint", "eslint", marker("eslint"));
    fakeTool(root, "typescript", "tsc", marker("tsc"));
    const b = bind(root);
    const results = [];
    for (const id of [ESLINT, TSC]) {
      const { result: r, outputs } = await runSensor(reg, id, { root, binding: b, mode: MODE });
      expect(r.status).toBe("NOT_PERFORMED");
      expect(r.reasons).toHaveLength(1);
      expect(r.reasons[0]!.startsWith(`${CONTAINMENT_UNAVAILABLE}: `)).toBe(true);
      expect(r).toMatchObject({ containment: "NOT_EXECUTED", invocations: [], tool: null });
      expect(outputs).toEqual([]);
      results.push(r);
    }
    expect(existsSync(join(root, "EXECUTED-eslint")) || existsSync(join(root, "EXECUTED-tsc"))).toBe(false);
    const gate = sensorGate(reg, [...results, await py(root, b)], b);
    expect(gate).toMatchObject({ clean: false, phase_status: "INSUFFICIENT" });
    expect(gate.blockers.every((l) => l.includes(CONTAINMENT_UNAVAILABLE))).toBe(true);
  });

  it("still reports NOT_APPLICABLE and mode/config reasons without executing anything", async () => {
    const root = repo({ "README.md": "x\n" }, []);
    const na = (await runSensor(reg, TSC, { root, binding: bind(root), mode: MODE })).result;
    expect([na.status, na.containment]).toEqual(["NOT_APPLICABLE", "NOT_EXECUTED"]);
    const ts = repo(CLEAN, []);
    const src = (await runSensor(reg, TSC, { root: ts, binding: bind(ts), mode: "SOURCE_ONLY" })).result;
    expect(src.reasons[0]).toMatch(/SOURCE_ONLY does not permit/);
  });

  it("the gate never admits a PASS, even one claiming nothing was executed", async () => {
    const root = repo({ "README.md": "x\n" }, []);
    const b = bind(root);
    const na = (await runSensor(reg, TSC, { root, binding: b, mode: MODE })).result;
    const forged: SensorResult = { ...na, status: "PASS" };
    const lint = (await runSensor(reg, ESLINT, { root, binding: b, mode: MODE })).result;
    const p = await py(root, b);
    expect(sensorGate(reg, [forged, lint, p], b).blockers).toEqual([
      "cdas.node.tsc: PASS is inadmissible: produced with containment NOT_EXECUTED; only sandboxed execution (Stage 8) can establish PASS"]);
    expect(sensorGate(reg, [na, lint, p], b).clean).toBe(true); // nothing applicable, nothing executed
  });
});

describe("ESLint warning policy is explicit: --max-warnings 0 (fail_on=warning)", () => {
  it("records the option in argv, and a warnings-only file is FAIL with exit code 1", async () => {
    const root = repo({ ...CLEAN, "src/b.js": "console.log(1);\n" });
    const r = await run(root, ESLINT);
    expect(r.invocations[0]!.argv).toEqual(["node", r.tool!.bin, "--config", "eslint.config.mjs", "--format", "json", "--max-warnings", "0", "--", ...r.targets]);
    expect(r.invocations[0]!.exit_code).toBe(1);
    expect(r.status).toBe("FAIL");
    expect(r.observations.map((o) => [o.rule, o.severity])).toEqual([["no-console", "warning"]]);
    // ESLint reports the exceeded maximum on stderr; that is recorded, not used for status.
    expect(r.reasons).toContainEqual(expect.stringMatching(/^eslint stderr \(\d+ bytes, not used for status\): ESLint found too many warnings/));
  }, 60_000);

  it("a relaxed policy is a different, versioned manifest (no --max-warnings; warnings recorded, not failing)", async () => {
    const relaxed = new SensorRegistry([{ manifest: { ...ESLINT_MANIFEST, version: "1-relaxed", fail_on: "error" }, adapter: eslintAdapter }]);
    const root = repo({ ...CLEAN, "src/b.js": "console.log(1);\n" });
    const { r } = await ran(relaxed, ESLINT, root);
    expect(r.invocations[0]!.argv).not.toContain("--max-warnings");
    expect([r.status, r.observations.length]).toEqual(["PASS", 1]);
    expect(relaxed.manifestHash(ESLINT)).not.toBe(reg.manifestHash(ESLINT));
  }, 60_000);
});

describe("stderr is captured and hashed but does not decide status", () => {
  const VALID_ESLINT = (exit: number, stderr: string) => `const args = process.argv.slice(process.argv.indexOf("--") + 1);
process.stdout.write(JSON.stringify(args.map((f) => ({ filePath: require("path").resolve(f), messages: [], errorCount: 0, warningCount: 0, fatalErrorCount: 0 }))));
process.stderr.write(${JSON.stringify(stderr)}); process.exitCode = ${exit};`;
  const VALID_TSC = (exit: number, stderr: string) => `const p = require("path");
for (const f of ["src/a.ts"]) process.stdout.write(p.resolve(f).split(p.sep).join("/") + "\\n");
process.stderr.write(${JSON.stringify(stderr)}); process.exitCode = ${exit};`;

  it.each([[ESLINT, VALID_ESLINT], [TSC, VALID_TSC]])("%s: valid output + expected exit + stderr noise → PASS, stderr noted", async (id, script) => {
    const { r } = await withFake(id, script(0, "(node:1) DeprecationWarning: something\n"));
    expect(r.status, r.reasons.join(" | ")).toBe("PASS");
    expect(r.reasons).toContainEqual(expect.stringMatching(/stderr \(\d+ bytes, not used for status\): \(node:1\) DeprecationWarning/));
    expect(r.invocations[0]!.stderr_bytes).toBeGreaterThan(0);
  }, REAL_TOOL_MS);

  it.each([[ESLINT, VALID_ESLINT], [TSC, VALID_TSC]])("%s: same output with an unexplained failure exit → INCONCLUSIVE", async (id, script) => {
    const { r } = await withFake(id, script(id === ESLINT ? 1 : 2, "something went wrong\n"));
    expect(r.status).toBe("INCONCLUSIVE");
    expectInconsistentOrUnverifiedCleanup(r);
  }, REAL_TOOL_MS);

  it.each([ESLINT, TSC])("%s: stderr with no machine-readable output → never PASS", async (id) => {
    const { r } = await withFake(id, "process.stderr.write('only stderr');");
    expect(r.status).toBe("INCONCLUSIVE");
  }, REAL_TOOL_MS);
});

describe("process-tree cleanup through the sensor pipeline", () => {
  it("a tool that leaves a background process running is INCONCLUSIVE, and the process is terminated", async () => {
    const script = `const { spawn } = require("child_process");
const g = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { detached: process.platform === "win32", stdio: "ignore", windowsHide: true });
g.unref();
require("fs").writeFileSync(require("path").join(process.cwd(), "grandchild.pid"), String(g.pid));
const args = process.argv.slice(process.argv.indexOf("--") + 1);
process.stdout.write(JSON.stringify(args.map((f) => ({ filePath: require("path").resolve(f), messages: [], errorCount: 0, warningCount: 0, fatalErrorCount: 0 }))));`;
    const root = repo(CLEAN, []);
    fakeTool(root, "eslint", "eslint", script);
    const { r } = await ran(roomyReg, ESLINT, root);
    const pid = Number(readFileSync(join(root, "grandchild.pid"), "utf8"));
    expect(isAlive(pid)).toBe(false);
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.reasons[0]).toMatch(/^eslint left 1 background process\(es\) running after exit; terminated/);
    expect(r.invocations[0]!.containment).toMatchObject({ trigger: "EXIT", descendants: 1, verified: true });
  }, 30_000);
});

describe("an unverified process-tree cleanup withholds interpretation (deterministic form of the 2026-10-11 flake)", () => {
  // On a starved host the process listing that verifies cleanup can time out (`spawnSync powershell.exe ETIMEDOUT`). The
  // sweep then reports "cleanup not verified" and the adapter, by design, does not interpret that run's output at all.
  // The pipeline result is still INCONCLUSIVE (fail-closed), but its reason is the cleanup one, not the adapter's
  // "inconsistent" reason. No machine load is needed to show this: build the same ProcessResult by hand.
  const VALID_ESLINT_STDOUT = (root: string): string =>
    JSON.stringify([{ filePath: join(root, "src/a.ts"), messages: [], errorCount: 0, warningCount: 0, fatalErrorCount: 0 }]);
  const exited = (stdout: string, containment: ProcessResult["containment"]): ProcessResult =>
    ({ outcome: "EXITED", exit_code: 1, signal: null, stdout, stderr: "something went wrong\n", error: null, containment });
  const input = (root: string) => ({ root, targets: ["src/a.ts"], boundFiles: new Set(["src/a.ts"]), toolRealDir: root, timeoutMs: 1500, failOn: "warning" as const });
  const unverified: NonNullable<ProcessResult["containment"]> = {
    method: "win32-tree", trigger: "EXIT", descendants: 0, survivors: 0, verified: false,
    detail: "process listing failed: spawnSync powershell.exe ETIMEDOUT",
  };
  const clean = { ...unverified, verified: true, detail: "no descendants" };

  it("unverified cleanup: the only trust reason is the cleanup one; the exit-consistency check is not reached", () => {
    const root = "/r";
    const t = eslintAdapter.interpret(exited(VALID_ESLINT_STDOUT(root), unverified), input(root)).trust;
    expect(t).toEqual(["eslint process-tree cleanup not verified (win32-tree, EXIT): process listing failed: spawnSync powershell.exe ETIMEDOUT"]);
    expect(processTrust("eslint", exited("", unverified), [0, 1], 1500)).toEqual(t);
  });

  it("verified clean cleanup: the same output is interpreted and exit 1 with no findings is reported as inconsistent", () => {
    const root = "/r";
    const t = eslintAdapter.interpret(exited(VALID_ESLINT_STDOUT(root), clean), input(root)).trust;
    expect(t.length).toBeGreaterThan(0);
    expect(t.join(" ")).toMatch(/inconsistent/);
    expect(t.join(" ")).not.toMatch(/cleanup not verified/);
  });
});
