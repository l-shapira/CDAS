import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fixedClock } from "@cdas/core";
import { runPythonAnalysis } from "@cdas/repo-intel";
import { evaluateDesign } from "../src/evaluate.js";

describe("Stage 13 Python architecture coverage", () => {
  let root: string | null = null;
  afterEach(() => {
    if (root !== null) rmSync(root, { recursive: true, force: true });
    root = null;
  });

  it("blocks a clean design result when Python source is outside the architecture graph", () => {
    root = mkdtempSync(join(tmpdir(), "cdas-python-stage13-"));
    mkdirSync(join(root, "app"));
    writeFileSync(join(root, "app", "main.py"), "def handler(request):\n    return request\n", "utf8");

    const receipt = evaluateDesign(root, { clock: fixedClock("2026-10-20T12:00:00.000Z") });
    const gate = receipt.hard_gates.results.find((r) => r.gate_id === "GATE_PYTHON_ARCHITECTURE_COVERAGE");

    expect(gate?.status).toBe("NOT_PERFORMED");
    expect(gate?.findings).toHaveLength(1);
    expect(receipt.hard_gates.clean).toBe(false);
    expect(receipt.overall_result).toBe("NEEDS_SPECIFICATION");
  });

  // Without the Stage 5 Python analysis supplied by the caller the gate cannot be evaluated, so it is NOT_PERFORMED (never a silent PASS).
  // With the analysis supplied it is evaluated for real: see "Python architecture adapter" below.
  it("is NOT_PERFORMED for every Python form when no Stage 5 analysis is supplied, including shebang-only and mixed repositories", () => {
    root = mkdtempSync(join(tmpdir(), "cdas-python-stage13-pin-"));
    mkdirSync(join(root, "bin"));
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "bin", "deploy"), "#!/usr/bin/env python3\nprint(1)\n", "utf8");
    writeFileSync(join(root, "src", "gui.pyw"), "x = 1\n", "utf8");
    writeFileSync(join(root, "src", "index.ts"), "export const x = 1;\n", "utf8");

    const receipt = evaluateDesign(root, { clock: fixedClock("2026-10-21T12:00:00.000Z") });
    const gates = receipt.hard_gates.results.filter((r) => r.gate_id === "GATE_PYTHON_ARCHITECTURE_COVERAGE");
    expect(gates).toHaveLength(1);
    expect(gates[0]!.status).toBe("NOT_PERFORMED");
    expect(gates[0]!.findings.map((f) => f.message).sort()).toEqual([
      "Python architecture analysis NOT_PERFORMED for bin/deploy",
      "Python architecture analysis NOT_PERFORMED for src/gui.pyw",
    ]);
    expect(receipt.hard_gates.clean).toBe(false);
  });

  describe("Python architecture adapter (analysis supplied)", () => {
    const clock = fixedClock("2026-11-05T12:00:00.000Z");
    const write = (rel: string, text: string): void => {
      const abs = join(root!, ...rel.split("/"));
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, text, "utf8");
    };
    const evaluate = async (): Promise<ReturnType<typeof evaluateDesign>> => {
      const { analysis } = await runPythonAnalysis(root!);
      return evaluateDesign(root!, { clock, pythonAnalysis: analysis });
    };
    const gateOf = (r: ReturnType<typeof evaluateDesign>) => r.hard_gates.results.find((g) => g.gate_id === "GATE_PYTHON_ARCHITECTURE_COVERAGE")!;

    it("PASSES a parsed Python package whose imports resolve, with no hardcoded NOT_PERFORMED", async () => {
      root = mkdtempSync(join(tmpdir(), "cdas-py-arch-pass-"));
      write("app/__init__.py", "");
      write("app/main.py", "import os\nfrom . import util\nfrom app.util import helper\n\ndef run():\n    return helper(os.getcwd())\n");
      write("app/util.py", "def helper(x):\n    return x\n");
      const gate = gateOf(await evaluate());
      expect(gate.status).toBe("PASS");
      expect(gate.reason).toContain("3 module(s)");
    });

    it("FAILS when a production Python file has a syntax error", async () => {
      root = mkdtempSync(join(tmpdir(), "cdas-py-arch-syntax-"));
      write("app/broken.py", "def f(:\n    pass\n");
      const gate = gateOf(await evaluate());
      expect(gate.status).toBe("FAIL");
      expect(gate.findings.some((f) => f.severity === "BLOCKING" && f.message.includes("syntax error"))).toBe(true);
    });

    it("FAILS on a blocking FORBIDDEN architecture constraint that matches a Python import", async () => {
      root = mkdtempSync(join(tmpdir(), "cdas-py-arch-forbidden-"));
      write("web/views.py", "from db import models\n");
      write("db/models.py", "x = 1\n");
      write("db/__init__.py", "");
      write(".cdas/design.json", JSON.stringify({
        schema: "cdas.design_config.v1", version: 1,
        architecture_constraints: [{ rule_id: "NO-WEB-TO-DB", description: "web must not import db", from_pattern: "web/**", to_pattern: "db/**", relationship: "FORBIDDEN", severity: "BLOCKING" }],
      }));
      const gate = gateOf(await evaluate());
      expect(gate.status).toBe("FAIL");
      expect(gate.findings.some((f) => f.message.includes("NO-WEB-TO-DB"))).toBe(true);
    });

    it("reports an import cycle as an advisory finding and still PASSES", async () => {
      root = mkdtempSync(join(tmpdir(), "cdas-py-arch-cycle-"));
      write("a.py", "import b\n");
      write("b.py", "import a\n");
      const gate = gateOf(await evaluate());
      expect(gate.status).toBe("PASS");
      expect(gate.findings.some((f) => f.severity === "ADVISORY" && f.message.includes("Import cycle"))).toBe(true);
    });

    it("is NOT_PERFORMED (not PASS) when a notebook cannot be parsed", async () => {
      root = mkdtempSync(join(tmpdir(), "cdas-py-arch-nb-"));
      write("a.py", "x = 1\n");
      write("n.ipynb", "{}");
      const gate = gateOf(await evaluate());
      expect(gate.status).toBe("NOT_PERFORMED");
      expect(gate.findings.some((f) => f.message.includes("n.ipynb"))).toBe(true);
    });

    it("gives byte-identical receipts on a double run", async () => {
      root = mkdtempSync(join(tmpdir(), "cdas-py-arch-det-"));
      write("a.py", "import b\n");
      write("b.py", "import a\n");
      expect(JSON.stringify(gateOf(await evaluate()))).toBe(JSON.stringify(gateOf(await evaluate())));
    });
  });

  it("emits no Python gate when there is no Python source", () => {
    root = mkdtempSync(join(tmpdir(), "cdas-python-stage13-none-"));
    writeFileSync(join(root, "index.ts"), "export const x = 1;\n", "utf8");
    const receipt = evaluateDesign(root, { clock: fixedClock("2026-10-21T12:00:00.000Z") });
    expect(receipt.hard_gates.results.some((r) => r.gate_id === "GATE_PYTHON_ARCHITECTURE_COVERAGE")).toBe(false);
  });
});
