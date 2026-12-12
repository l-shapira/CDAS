import { describe, expect, it } from "vitest";
import { analyzePythonSources, loadPythonParser, runPythonAnalysis } from "../src/index.js";
import { repoOf } from "./fixtures.js";

const binding = { subject_hash: "0".repeat(64), binding_hash: "1".repeat(64) };

describe("Stage 5 Python syntax and structural analysis", () => {
  it("extracts syntax structures and reports risky calls as observations only", async () => {
    const loaded = await loadPythonParser();
    expect(loaded.ok).toBe(true);
    if (!loaded.ok) return;
    const result = analyzePythonSources({
      files: [{ path: "app/main.py", origin: "production", text: "from subprocess import run\n\n@route('/run')\nasync def handler(request):\n    return eval(request)\n" }],
      parser: loaded.parser,
      parserUnavailableReason: null,
      binding,
    });
    expect(result.files[0]).toMatchObject({ status: "PARSED", error_count: 0 });
    expect(result.structures.map((s) => s.kind)).toEqual(expect.arrayContaining(["module", "from_import", "decorator", "async_function"]));
    expect(result.call_observations).toEqual([expect.objectContaining({ callee: "eval", category: "dynamic-execution", status: "OBSERVATION" })]);
    expect(result.analyses.find((a) => a.analysis_id === "python.security-semantics")?.status).toBe("NOT_PERFORMED");
    expect(result.gate.clean).toBe(false);
  });

  it("reports unavailable parser and parse errors as non-pass coverage", () => {
    const unavailable = analyzePythonSources({ files: [{ path: "app.py", origin: "production", text: "x = 1" }], parser: null, parserUnavailableReason: "hash mismatch", binding });
    expect(unavailable.files[0]).toMatchObject({ status: "NOT_PARSED", reason: "hash mismatch" });
    expect(unavailable.gate.clean).toBe(false);
    expect(unavailable.analyses[0]?.status).toBe("NOT_PERFORMED");
  });

  it("reads Python source through the Stage 4a bound inventory reader", async () => {
    const root = repoOf("node-express", { "src/app.py": "def handler(request):\n    return eval(request)\n" });
    const { analysis, binding } = await runPythonAnalysis(root);
    expect(analysis.binding.subject_hash).toBe(binding.subject_hash);
    expect(analysis.files).toContainEqual(expect.objectContaining({ path: "src/app.py", status: "PARSED", origin: "production" }));
    expect(analysis.call_observations).toContainEqual(expect.objectContaining({ callee: "eval", category: "dynamic-execution" }));
    expect(analysis.gate.clean).toBe(false);
  });
});
