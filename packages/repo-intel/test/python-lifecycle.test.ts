import { symlinkSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { analyzePythonSources, loadPythonParser, refineByContent, classifyFile, runDataflow, runInventory, runPythonAnalysis, type PythonParser } from "../src/index.js";
import { fixtureRepo, tempDir, write } from "./fixtures.js";

const binding = { subject_hash: "0".repeat(64), binding_hash: "1".repeat(64) };
const parser = async (): Promise<PythonParser> => {
  const loaded = await loadPythonParser();
  if (!loaded.ok) throw new Error(`hash-locked Python grammar must load in this checkout: ${loaded.reason}`);
  return loaded.parser;
};
const analyze = async (text: string, path = "app/main.py", origin: "production" | "test" = "production") =>
  analyzePythonSources({ files: [{ path, origin, text }], parser: await parser(), parserUnavailableReason: null, binding });

describe("Stage 5 Python call observations: import aliases, builtins and negative controls (G1)", () => {
  it("resolves import aliases, from-imports and bare builtins to the canonical callee", async () => {
    const r = await analyze([
      "import subprocess as sp", "from subprocess import run, check_output as co", "from os import system", "import pickle",
      "def h(x):", "    sp.run(x)", "    run(x)", "    co(x)", "    system(x)", "    open(x)", "    pickle.loads(x)", "",
    ].join("\n"));
    expect(r.call_observations.map((o) => [o.callee, o.callee_text, o.resolution, o.enclosing_symbol])).toEqual([
      ["subprocess.run", "sp.run", "IMPORT_ALIAS", "h"],
      ["subprocess.run", "run", "IMPORT_ALIAS", "h"],
      ["subprocess.check_output", "co", "IMPORT_ALIAS", "h"],
      ["os.system", "system", "IMPORT_ALIAS", "h"],
      ["builtins.open", "open", "BUILTIN", "h"],
      ["pickle.loads", "pickle.loads", "LITERAL", "h"],
    ]);
    expect(r.call_observations.every((o) => o.status === "OBSERVATION" && o.evidence_basis === "SYNTAX_STRUCTURE")).toBe(true);
  });

  it("does not observe strings, comments, methods named like risky APIs, safe variants, or names imported from elsewhere", async () => {
    const r = await analyze([
      "from mylib import open", "import yaml", "s = 'eval(x)'", "# exec(x)",
      "def h(obj, x):", "    obj.eval(x)", "    open(x)", "    yaml.safe_load(x)", "    my_subprocess.run(x)", "",
    ].join("\n"));
    expect(r.call_observations).toEqual([]);
  });

  it("states that observations are incomplete and names unresolvable star/relative imports", async () => {
    const r = await analyze("from os import *\nfrom . import helpers\nsystem('x')\n");
    expect(r.call_observations).toEqual([]);
    const row = r.analyses.find((a) => a.analysis_id === "python.call-observations")!;
    expect(row.status).toBe("PARTIAL");
    expect(row.reason).toMatch(/absence of an observation is not evidence of absence/);
    expect(row.reason).toMatch(/unresolvable imports: .*from os import \*/);
    expect(row.reason).toMatch(/from \. import helpers/);
  });

  it("a parser-unavailable run reports call observations NOT_PERFORMED", () => {
    const r = analyzePythonSources({ files: [{ path: "a.py", origin: "production", text: "eval(x)" }], parser: null, parserUnavailableReason: "hash mismatch", binding });
    expect(r.analyses.find((a) => a.analysis_id === "python.call-observations")!.status).toBe("NOT_PERFORMED");
    expect(r.call_observations).toEqual([]);
  });
});

describe("Stage 5 Python file handling (pythonplan §6 parsing cases)", () => {
  it("parses .pyi stubs and keeps syntax-error locations; test-origin errors are not production blockers", async () => {
    const p = await parser();
    const r = analyzePythonSources({
      files: [
        { path: "pkg/types.pyi", origin: "production", text: "def f(x: int) -> str: ...\n" },
        { path: "tests/test_bad.py", origin: "test", text: "def broken(:\n    pass\n" },
      ],
      parser: p, parserUnavailableReason: null, binding,
    });
    expect(r.files.find((f) => f.path === "pkg/types.pyi")).toMatchObject({ status: "PARSED", error_count: 0 });
    const bad = r.files.find((f) => f.path === "tests/test_bad.py")!;
    expect(bad.status).toBe("PARSED_WITH_ERRORS");
    expect(bad.first_error).toMatchObject({ path: "tests/test_bad.py", line: 1 });
    expect(r.gate.blockers.some((b) => b.startsWith("tests/test_bad.py"))).toBe(false);
    expect(r.gate.clean).toBe(false);
    expect(r.analyses.find((a) => a.analysis_id === "python.syntax-structure")!.status).toBe("PARTIAL");
  });

  it("an oversized file is NOT_PARSED with the limit stated and blocks the gate", async () => {
    const r = analyzePythonSources({ files: [{ path: "big.py", origin: "production", text: "x = 1\n".repeat(100) }], parser: await parser(), parserUnavailableReason: null, binding, maxFileBytes: 64 });
    expect(r.files[0]).toMatchObject({ status: "NOT_PARSED", reason: "file exceeds 64 byte syntax analysis limit" });
    expect(r.gate.blockers).toContain("big.py: file exceeds 64 byte syntax analysis limit");
  });

  it("a Python-only repository: .py/.pyw/shebang parsed, notebook NOT_PARSED, shell script excluded, syntax error located", async () => {
    const root = fixtureRepo({
      "pyproject.toml": "[project]\nname = 'x'\n",
      "app/main.py": "import subprocess as sp\ndef go(c):\n    sp.run(c)\n",
      "app/gui.pyw": "print('hi')\n",
      "bin/deploy": "#!/usr/bin/env python3\nimport os\nos.system('x')\n",
      "bin/run.sh": "#!/bin/sh\necho hi\n",
      "notebooks/demo.ipynb": "{\"cells\": []}\n",
      "app/broken.py": "def f(:\n",
    });
    const { analysis } = await runPythonAnalysis(root);
    const by = Object.fromEntries(analysis.files.map((f) => [f.path, f]));
    expect(Object.keys(by).sort()).toEqual(["app/broken.py", "app/gui.pyw", "app/main.py", "bin/deploy", "notebooks/demo.ipynb"]);
    expect(by["app/main.py"]).toMatchObject({ status: "PARSED" });
    expect(by["app/gui.pyw"]).toMatchObject({ status: "PARSED" });
    expect(by["bin/deploy"]).toMatchObject({ status: "PARSED" });
    expect(by["notebooks/demo.ipynb"]).toMatchObject({ status: "NOT_PARSED", reason: "Jupyter notebook JSON/cell extraction is NOT_PERFORMED" });
    expect(by["app/broken.py"]).toMatchObject({ status: "PARSED_WITH_ERRORS" });
    expect(analysis.call_observations.map((o) => `${o.location.path}:${o.callee}`)).toEqual(["app/main.py:subprocess.run", "bin/deploy:os.system"]);
    expect(analysis.gate.clean).toBe(false);
    expect(analysis.analyses.find((a) => a.analysis_id === "python.syntax-structure")!.status).toBe("PARTIAL");
    expect(analysis.analyses.find((a) => a.analysis_id === "python.security-semantics")!.status).toBe("NOT_PERFORMED");
  });

  it("is deterministic: two runs on the unchanged tree are byte-identical", async () => {
    const root = fixtureRepo({ "a.py": "import os\nos.system('x')\n", "b.py": "from pickle import loads\nloads(b'')\n", "c.ipynb": "{}" });
    const one = JSON.stringify((await runPythonAnalysis(root)).analysis);
    const two = JSON.stringify((await runPythonAnalysis(root)).analysis);
    expect(two).toBe(one);
  });

  it("a symlinked .py is never followed and is reported NOT_PARSED", async (ctx) => {
    const root = tempDir("py-symlink");
    write(root, { "real/target.py": "eval('x')\n", "app/ok.py": "x = 1\n" });
    try { symlinkSync(join(root, "real", "target.py"), join(root, "app", "link.py"), "file"); } catch { ctx.skip("symlink creation not permitted on this host"); return; }
    const { analysis } = await runPythonAnalysis(root);
    const link = analysis.files.find((f) => f.path === "app/link.py");
    if (link === undefined) { expect(analysis.files.map((f) => f.path)).not.toContain("app/link.py"); return; }
    expect(link).toMatchObject({ status: "NOT_PARSED" });
    expect(analysis.call_observations.filter((o) => o.location.path === "app/link.py")).toEqual([]);
  });
});

describe("Python presence propagates to inventory and Stage 6 (G4, D3)", () => {
  it("classifies .pyw by extension and extension-less Python-shebang scripts by content; other scripts stay unclassified", () => {
    expect(classifyFile("app/gui.pyw").language).toBe("python");
    const bare = classifyFile("bin/deploy");
    expect(bare.language).toBeNull();
    expect(refineByContent(bare, "#!/usr/bin/env python3\nprint(1)\n").language).toBe("python");
    expect(refineByContent(bare, "#!/usr/bin/python\n").language).toBe("python");
    expect(refineByContent(bare, "#!/usr/bin/env -S python3.13 -u\n").language).toBe("python");
    expect(refineByContent(bare, "#!/bin/sh\npython3 x.py\n").language).toBeNull();
    expect(refineByContent(bare, "#!/usr/bin/env pythonic-tool\n").language).toBeNull();
    expect(refineByContent(classifyFile("notes.txt"), "#!/usr/bin/env python\n").language).toBeNull();
  });

  it("the inventory itself classifies .pyw and shebang scripts as Python source; units mirror that classification exactly", () => {
    const root = fixtureRepo({ "app/gui.pyw": "x = 1\n", "bin/deploy": "#!/usr/bin/env python3\n", "bin/run.sh": "#!/bin/sh\n", "bin/notes": "#!/usr/bin/env python3 is in prose here\n" });
    let files: { path: string; language: string | null }[] = [];
    const { inventory } = runInventory(root, {}, (c) => { files = c.files; });
    // Authoritative per-file classification produced by the Stage 4a classifier (path rules + content refinement).
    const lang = Object.fromEntries(files.map((f) => [f.path, f.language]));
    expect(lang["app/gui.pyw"]).toBe("python");
    expect(lang["bin/deploy"]).toBe("python");
    expect(lang["bin/run.sh"]).toBeNull();
    expect(lang["bin/notes"]).toBe("python"); // a shebang line naming python is a Python interpreter directive, whatever follows
    // Published counts and the analysis row are derived from that classification, never the other way round.
    const classified = files.filter((f) => f.language === "python").map((f) => f.path).sort();
    expect(inventory.files.by_language.python).toBe(classified.length);
    const row = inventory.analyses.find((a) => a.analysis_id === "python.source-analysis")!;
    expect(row.status).toBe("NOT_PERFORMED");
    expect([...row.units].sort()).toEqual(classified);
  });

  it("Stage 6 dataflow declares python.dataflow NOT_PERFORMED for every Python unit instead of omitting it (D3)", () => {
    const root = fixtureRepo({ "package.json": "{\"name\":\"x\",\"version\":\"1.0.0\"}", "src/app.js": "module.exports = 1;\n", "src/app.py": "eval(x)\n", "bin/deploy": "#!/usr/bin/env python\n" });
    const { dataflow } = runDataflow(root);
    const row = dataflow.analyses.find((a) => a.analysis_id === "python.dataflow");
    expect(row).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Python semantic/data-flow adapter" });
    expect(row!.units).toEqual(["bin/deploy", "src/app.py"]);
  });

  it("Stage 6 emits no python.dataflow row when there is no Python source", () => {
    const root = fixtureRepo({ "package.json": "{\"name\":\"x\",\"version\":\"1.0.0\"}", "src/app.js": "module.exports = 1;\n" });
    expect(runDataflow(root).dataflow.analyses.some((a) => a.analysis_id === "python.dataflow")).toBe(false);
  });
});
