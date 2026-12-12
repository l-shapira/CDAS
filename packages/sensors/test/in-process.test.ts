import { createRequire, syncBuiltinESMExports } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalJson } from "@cdas/core";
import {
  assessResult, builtinRegistry, CONTAINMENT_UNAVAILABLE, ESLINT_MANIFEST, eslintAdapter, inadmissible, PYTHON_ANALYZER_ID, PYTHON_CALL_RULES,
  PYTHON_SYNTAX_MANIFEST, PYTHON_SYNTAX_SENSOR, pythonFindings, pythonSyntaxAnalyzer, runSensor, SensorRegistry, SensorRegistryError, sensorGate,
  TSC_MANIFEST, tscAdapter, type InProcessAnalyzer, type SensorResult,
} from "../src/index.js";
import { bind, MODE, repo } from "./fixture.js";

/**
 * Item 3 (python-stage-audit.md, pyinstalls.txt §1.D): the Stage 5 Python analyzer as a registered IN_PROCESS sensor.
 * Regression set: executes without a process, process sensors unchanged, raw observations become unverified findings,
 * analyzer failure is never PASS, skipped files stay visible, stale input is refused, missing/disabled sensors block,
 * and identical input yields identical output. User decisions 2026-10-21: graded severities, never PASS, built-in required.
 */

const reg = builtinRegistry();
const PY = PYTHON_SYNTAX_SENSOR;
const SRC = "import pickle, subprocess\n\ndef go(x):\n    eval(x)\n    subprocess.run(x)\n    return pickle.loads(x)\n";
const runPy = async (registry: SensorRegistry, root: string, b = bind(root, registry), mode: typeof MODE | "SOURCE_ONLY" = MODE, signal?: AbortSignal) =>
  (await runSensor(registry, PY, { root, binding: b, mode, ...(signal ? { signal } : {}) })).result;

/** Counts every child_process entry point (CJS and ESM bindings alike) while `fn` runs. */
async function countSpawns<T>(fn: () => Promise<T>): Promise<{ value: T; spawns: string[] }> {
  const cp = createRequire(import.meta.url)("node:child_process") as Record<string, unknown>;
  const names = ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"];
  const saved = new Map(names.map((n) => [n, cp[n]]));
  const spawns: string[] = [];
  for (const n of names) {
    const orig = cp[n] as (...a: unknown[]) => unknown;
    cp[n] = (...a: unknown[]) => { spawns.push(`${n} ${String(a[0])}`); return orig(...a); };
  }
  syncBuiltinESMExports();
  try {
    return { value: await fn(), spawns };
  } finally {
    for (const [n, f] of saved) cp[n] = f;
    syncBuiltinESMExports();
  }
}

/** A registry with the real manifest and a test analyzer (only CDAS code can supply one). */
const withAnalyzer = (analyzer: Partial<InProcessAnalyzer>, manifest: object = PYTHON_SYNTAX_MANIFEST) => {
  const real = pythonSyntaxAnalyzer();
  return new SensorRegistry([{ manifest, analyzer: { analyzer_id: real.analyzer_id, version: real.version, select: real.select, analyze: real.analyze, ...analyzer } }]);
};

describe("in-process sensor executes (no process spawned)", () => {
  it("calls the analyzer directly: no child process, no fabricated command, PID, exit code or tool", async () => {
    const root = repo({ "app.py": SRC }, []);
    const b = bind(root);
    const { value: r, spawns } = await countSpawns(() => runPy(reg, root, b));
    expect(spawns).toEqual([]);
    expect(r).toMatchObject({ sensor_id: PY, containment: "IN_PROCESS", invocations: [], tool: null, configuration: null, targets: ["app.py"] });
    expect(r.sandbox).toBeUndefined();
    expect(r.in_process).toMatchObject({ analyzer_id: PYTHON_ANALYZER_ID, outcome: "COMPLETED" });
    // Every byte read is recorded, including extension-less files read only to classify them by content.
    expect(r.in_process!.inputs).toEqual(b.files.filter((f) => f.path === "app.py" || f.path === ".gitignore").map(({ path, sha256 }) => ({ path, sha256 })));
    expect(r.in_process!.identity).toMatchObject({ grammar: expect.any(String), grammar_sha256: expect.stringMatching(/^[0-9a-f]{64}$/) });
    expect(Object.keys(r.deps)).toContain("file:app.py");
  });

  it("is registered built-in and required, and identifies an extension-less shebang script by content", async () => {
    expect(reg.describe(PY)).toMatchObject({ required: true, execution: { kind: "IN_PROCESS", analyzer: PYTHON_ANALYZER_ID } });
    const root = repo({ "bin/tool": `#!/usr/bin/env python3\n${SRC}`, "bin/sh-tool": "#!/bin/sh\necho hi\n", "notes.txt": "eval(x)\n" }, []);
    const r = await runPy(reg, root);
    expect(r.targets).toEqual(["bin/tool"]);
    expect(r.observations.map((o) => o.location?.path)).toContain("bin/tool");
  });
});

describe("existing process sensors are unchanged", () => {
  it("keep their manifests, hashes and fail-closed refusal", async () => {
    const nodeOnly = new SensorRegistry([{ manifest: ESLINT_MANIFEST, adapter: eslintAdapter }, { manifest: TSC_MANIFEST, adapter: tscAdapter }]);
    for (const id of ["cdas.node.eslint", "cdas.node.tsc"]) expect(reg.manifestHash(id)).toBe(nodeOnly.manifestHash(id));
    expect(() => reg.manifest(PY)).toThrow(/IN_PROCESS; it has no process manifest/);
    expect(() => reg.adapter(PY)).toThrow(SensorRegistryError);
    const root = repo({ "tsconfig.json": "{}\n", "src/a.ts": "export const a = 1;\n" });
    const r = (await runSensor(reg, "cdas.node.tsc", { root, binding: bind(root), mode: MODE })).result;
    expect(r).toMatchObject({ status: "NOT_PERFORMED", containment: "NOT_EXECUTED" });
    expect(r.reasons[0]!.startsWith(`${CONTAINMENT_UNAVAILABLE}: `)).toBe(true);
    expect(r.in_process).toBeUndefined();
  });
});

describe("Python diagnostics become unverified findings", () => {
  it("observations carry full provenance and map to `observed` findings at E1 with graded severities", async () => {
    const root = repo({ "app.py": SRC }, []);
    const b = bind(root);
    const r = await runPy(reg, root, b);
    expect(r.observations.length).toBeGreaterThanOrEqual(3);
    for (const o of r.observations) {
      expect(o.severity).toBe("warning");
      expect(o.provenance).toMatchObject({ sensor_id: PY, analyzer_id: PYTHON_ANALYZER_ID, verification: "RAW_OBSERVATION", source_sha256: expect.stringMatching(/^[0-9a-f]{64}$/) });
      expect(PYTHON_SYNTAX_MANIFEST.rule_ids).toContain(o.provenance!.cdas_rule_id);
    }
    const { findings, refused } = pythonFindings(reg, r, b);
    expect(refused).toEqual([]);
    expect(findings).toHaveLength(r.observations.length);
    for (const f of findings) {
      expect(f).toMatchObject({ state: "observed", evidence_level: "E1", class: "security" });
      expect(f.evidence).toEqual([expect.objectContaining({ kind: "static", level: "E1", polarity: "supports" })]);
    }
    const sev = (rule: string) => findings.find((f) => f.rule_id === rule)?.severity.value;
    expect(sev(PYTHON_CALL_RULES["dynamic-execution"].rule_id)).toBe("high");
    expect(sev(PYTHON_CALL_RULES["process-execution"].rule_id)).toBe("high");
    expect(sev(PYTHON_CALL_RULES["unsafe-deserialization"].rule_id)).toBe("high");
  });

  it("never establishes PASS: a forged IN_PROCESS PASS is inadmissible at the gate", async () => {
    const root = repo({ "app.py": "x = 1\n" }, []);
    const b = bind(root);
    const r = await runPy(reg, root, b);
    expect(r.status).not.toBe("PASS");
    const forged: SensorResult = { ...r, status: "PASS", reasons: [] };
    expect(inadmissible(forged, "PASS")).toMatch(/never establish PASS/);
    const g = sensorGate(reg, [forged], b);
    expect(g.clean).toBe(false);
    expect(g.blockers).toContainEqual(expect.stringMatching(/^cdas\.python\.syntax: PASS is inadmissible: produced IN_PROCESS/));
    expect(inadmissible({ ...r, tool: { package: "x" } as never }, r.status)).toMatch(/process or sandbox records/);
  });
});

describe("analyzer failure is reported, never a false PASS", () => {
  it("a throwing analyzer is INCONCLUSIVE with no observations, and blocks the gate", async () => {
    const root = repo({ "app.py": SRC }, []);
    const registry = withAnalyzer({ analyze: () => Promise.reject(new Error("boom")) });
    const b = bind(root, registry);
    const r = await runPy(registry, root, b);
    expect(r).toMatchObject({ status: "INCONCLUSIVE", observations: [], in_process: { outcome: "THREW" } });
    expect(r.reasons[0]).toMatch(/threw: boom/);
    expect(sensorGate(registry, [r], b).blockers).toContainEqual(expect.stringMatching(/^cdas\.python\.syntax: INCONCLUSIVE/));
    expect(pythonFindings(registry, r, b).refused).toEqual(["analyzer outcome THREW"]);
  });

  it("an unavailable parser is NOT_PERFORMED, and cancellation discards partial output", async () => {
    const root = repo({ "app.py": SRC }, []);
    const noParser = withAnalyzer(pythonSyntaxAnalyzer({ loadParser: () => Promise.resolve({ ok: false, reason: "grammar hash mismatch" }) }));
    const r = await runPy(noParser, root, bind(root, noParser));
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons).toEqual(["Python parser unavailable: grammar hash mismatch"]);
    const ac = new AbortController();
    ac.abort();
    const c = await runPy(reg, root, bind(root), MODE, ac.signal);
    expect(c).toMatchObject({ status: "NOT_PERFORMED", observations: [], in_process: { outcome: "CANCELLED" } });
  });

  it("observations outside the manifest's rules or without provenance invalidate the output", async () => {
    const root = repo({ "app.py": SRC }, []);
    const rogue = withAnalyzer({
      analyze: () => Promise.resolve({ kind: "ANALYZED", targets: ["app.py"], identity: {}, trust: [], coverage: [],
        observations: [{ rule: "python.x", severity: "error", message: "m", location: { path: "app.py", line: 1, column: 1 } }] }),
    });
    const r = await runPy(rogue, root, bind(root, rogue));
    expect(r).toMatchObject({ status: "INCONCLUSIVE", observations: [] });
    expect(r.reasons[0]).toMatch(/lack provenance or name a rule outside/);
  });
});

describe("skipped Python files remain visible coverage gaps", () => {
  it("notebooks and oversize files are named in the reasons and keep the result INCONCLUSIVE", async () => {
    const root = repo({ "app.py": "x = 1\n", "nb.ipynb": '{"cells": []}\n', "big.py": `y = "${"a".repeat(400)}"\n` }, []);
    const small = withAnalyzer(pythonSyntaxAnalyzer({ maxFileBytes: 200 }));
    const r = await runPy(small, root, bind(root, small));
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.targets).toEqual(["app.py", "big.py", "nb.ipynb"]);
    expect(r.reasons).toContainEqual(expect.stringMatching(/^nb\.ipynb: skipped: Jupyter notebook/));
    expect(r.reasons).toContainEqual(expect.stringMatching(/^big\.py: /));
  });
});

describe("stale input is refused or invalidated", () => {
  it("a file changed after binding is refused before analysis", async () => {
    const root = repo({ "app.py": SRC }, []);
    const b = bind(root);
    writeFileSync(join(root, "app.py"), "eval(y)\n");
    const r = await runPy(reg, root, b);
    expect(r).toMatchObject({ status: "INCONCLUSIVE", observations: [] });
    expect(r.reasons).toContainEqual(expect.stringMatching(/stale input: app\.py differs from the bound subject/));
  });

  it("a file changed while the analyzer ran invalidates every observation", async () => {
    const root = repo({ "app.py": SRC }, []);
    const real = pythonSyntaxAnalyzer();
    const mutating = withAnalyzer({ analyze: async (input) => { const a = await real.analyze(input); writeFileSync(join(root, "app.py"), "pass\n"); return a; } });
    const r = await runPy(mutating, root, bind(root, mutating));
    expect(r).toMatchObject({ status: "INCONCLUSIVE", observations: [] });
    expect(r.reasons[0]).toBe("bound files changed while the sensor ran: app.py");
  });

  it("a file changed after the run makes the result stale: no findings, and the gate does not count it", async () => {
    const root = repo({ "app.py": SRC }, []);
    const b = bind(root);
    const r = await runPy(reg, root, b);
    writeFileSync(join(root, "app.py"), `${readFileSync(join(root, "app.py"), "utf8")}# edit\n`);
    const now = bind(root);
    expect(assessResult(reg, r, now).stale).toBe(true);
    const f = pythonFindings(reg, r, now);
    expect(f.findings).toEqual([]);
    expect(f.refused[0]).toMatch(/^stale: /);
    expect(sensorGate(reg, [r], now).blockers).toContainEqual(expect.stringMatching(/^cdas\.python\.syntax: NOT_PERFORMED \(stale\)/));
  });
});

describe("missing or disabled sensors are not silently successful", () => {
  it("no result, a disallowed mode, or an analyzer mismatch never yields a clean gate", async () => {
    const root = repo({ "app.py": SRC }, []);
    const b = bind(root);
    expect(sensorGate(reg, [], b).blockers).toContainEqual("cdas.python.syntax: NOT_PERFORMED: no result recorded");
    const restricted = withAnalyzer({}, { ...PYTHON_SYNTAX_MANIFEST, allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION"] });
    const rb = bind(root, restricted);
    const r = await runPy(restricted, root, rb, "SOURCE_ONLY");
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons[0]).toMatch(/review mode SOURCE_ONLY is not allowed/);
    expect(sensorGate(restricted, [r], rb).clean).toBe(false);
    expect(() => withAnalyzer({ analyzer_id: "cdas.other" })).toThrow(/names analyzer cdas\.repo-intel\.python but is paired with analyzer cdas\.other/);
    expect(() => new SensorRegistry([{ manifest: { ...PYTHON_SYNTAX_MANIFEST, execution: { kind: "PROCESS" } }, analyzer: pythonSyntaxAnalyzer() }])).toThrow(SensorRegistryError);
    await expect(runSensor(reg, "cdas.python.nope", { root, binding: b, mode: MODE })).rejects.toThrow(/unknown sensor id/);
  });
});

describe("same input analyzed twice", () => {
  it("produces identical results, identities and findings", async () => {
    const root = repo({ "app.py": SRC, "lib/util.py": "import os\nos.system('ls')\nopen('f')\n" }, []);
    const b = bind(root);
    const [r1, r2] = [await runPy(reg, root, b), await runPy(reg, root, b)];
    expect(canonicalJson(r1)).toBe(canonicalJson(r2));
    expect(canonicalJson(pythonFindings(reg, r1, b))).toBe(canonicalJson(pythonFindings(reg, r2, b)));
  });
});
