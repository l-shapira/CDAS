import { describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixtureRepo } from "../../store/test/helpers.js";
import { buildReport } from "../src/report-builder.js";
import { pythonAnalysisTool } from "../src/python.js";
import { withReviewExport } from "./dede-test-context.js";

describe("Stage 5 Python MCP analysis", () => {
  it("traces a bound repository import and cross-file parameter forwarding", async () => {
    const root = fixtureRepo({
      "pyproject.toml": '[project]\nname = "local-flow"\nversion = "1.0.0"\n',
      "start.py": "from helper import identity as forward\ndef start(value):\n    return forward(value)\n",
      "helper.py": "def identity(input):\n    return input\n",
      "dynamic.py": "def unresolved(handler, input):\n    return handler(input)\n",
    });
    const result = await withReviewExport(root, () => pythonAnalysisTool({ root }));
    expect(result.ok).toBe(true);
    const analysis = JSON.parse(result.text);
    expect(analysis.semantic_observations.imports).toContainEqual({ path: "start.py", alias: "forward", name: "helper.identity", resolved_path: "helper.py" });
    expect(analysis.semantic_observations.forwarding).toContainEqual({
      function: { path: "start.py", symbol: "start", line: 2 }, parameter: "value",
      through: [{ path: "helper.py", symbol: "identity", line: 1 }],
    });
    expect(analysis.semantic_observations.unresolved).toContainEqual(expect.objectContaining({ function: { path: "dynamic.py", symbol: "unresolved", line: 1 } }));
    const report = buildReport("local-flow", root, [{ tool: "cdas_analyze_python", text: result.text, isError: !result.ok, args: {}, ms: 0 }]);
    expect(report).toContain("start.py:2 start forwards value through helper.py:1 identity");
  });
  it("returns bound syntax observations and explicit non-performed semantic coverage", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdas-python-mcp-"));
    try {
      mkdirSync(join(root, "src"));
      writeFileSync(join(root, "src", "app.py"), "async def handler(request):\n    return eval(request)\n", "utf8");
      const result = await withReviewExport(root, () => pythonAnalysisTool({ root }));
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      const analysis = JSON.parse(result.text) as { files: Array<{ path: string; status: string }>; call_observations: Array<{ callee: string; status: string }>; analyses: Array<{ analysis_id: string; status: string }> };
      expect(analysis.files).toContainEqual(expect.objectContaining({ path: "src/app.py", status: "PARSED" }));
      expect(analysis.call_observations).toContainEqual(expect.objectContaining({ callee: "eval", status: "OBSERVATION" }));
      expect(analysis.analyses).toContainEqual(expect.objectContaining({ analysis_id: "python.security-semantics", status: "NOT_PERFORMED" }));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
