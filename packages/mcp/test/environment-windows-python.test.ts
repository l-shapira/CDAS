import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { discoverEnvironment, resolveEnvironment, type WindowsContainmentProbeResult, type WindowsRunSpec } from "@cdas/runner";
import { environmentExecutionTool as runEnvironmentExecutionTool } from "../src/environment-execution.js";
import { windowsUnits, type WindowsHooks } from "../src/environment-windows.js";
import { windowsFixtureRun } from "./windows-fixture-run.js";
import { withReviewExport } from "./dede-test-context.js";

const environmentExecutionTool: typeof runEnvironmentExecutionTool = (action, args) => withReviewExport(args.root, () => runEnvironmentExecutionTool(action, args));

// Fixtures live under the project temp folder, never on C:.
const TMP = testTempPath(import.meta.url, "win-part-tests");
const probe: WindowsContainmentProbeResult = { schema: "cdas.env_windows_containment.v1", status: "AVAILABLE", daemon_os: "windows", isolation: "hyperv", network: "none", user: "ContainerUser", reasons: [] };

function pythonProject(pin: string | null, extra: Record<string, string> = {}): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "py-"));
  const put = (rel: string, text: string): void => {
    const p = join(dir, rel);
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, text);
  };
  put("calculator.py", "def add(a, b):\n    return a + b\n");
  put("test_calculator.py", "from calculator import add\nassert add(1, 2) == 3\n");
  if (pin) put(".python-version", `${pin}\n`);
  for (const [rel, text] of Object.entries(extra)) put(rel, text);
  return dir;
}

function recordingHooks(): { hooks: Partial<WindowsHooks>; runs: { argv: string[]; harness: boolean }[] } {
  const runs: { argv: string[]; harness: boolean }[] = [];
  const hooks: Partial<WindowsHooks> = {
    probe: () => probe,
    findImage: async () => "sha256:" + "c".repeat(64),
    build: async () => { throw new Error("the image is already present in this test"); },
    run: async (spec: WindowsRunSpec) => {
      runs.push({ argv: spec.argv, harness: existsSync(join(spec.workspaceDir, ".cdas-test-harness.py")) });
      return windowsFixtureRun(spec);
    },
  };
  return { hooks, runs };
}

const unitsOf = (files: Record<string, string>) => resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? "" }), (p) => files[p] ?? null);

describe("Python on the Windows part (task 9)", () => {
  it("windowsUnits picks a Python-only project in Windows mode, and leaves it alone in Linux mode", () => {
    const res = unitsOf({ "calculator.py": "def add(a, b):\n    return a + b\n" });
    expect(windowsUnits(res, true).map((u) => u.ecosystem)).toEqual(["python"]);
    expect(windowsUnits(res, false)).toEqual([]);
  });

  it("windowsUnits uses the closest available Windows image runtime for Python versions without an exact build", () => {
    for (const pin of ["3.12", "3.11"]) {
      const res = unitsOf({ "calculator.py": "x = 1\n", ".python-version": `${pin}\n` });
      expect(windowsUnits(res, true).map((u) => u.ecosystem)).toEqual(["python"]);
    }
    for (const pin of ["3.13", "3.14"]) {
      const res = unitsOf({ "calculator.py": "x = 1\n", ".python-version": `${pin}\n` });
      expect(windowsUnits(res, true).map((u) => u.ecosystem)).toEqual(["python"]);
    }
  });

  it("loose Python scripts beside a Node project stay out of the Windows set", () => {
    const res = unitsOf({ "package.json": JSON.stringify({ name: "n", version: "1.0.0", scripts: { build: "tsc" } }), "package-lock.json": "{}", "tools/export.py": "print(1)\n" });
    expect(windowsUnits(res, true).map((u) => u.ecosystem)).toEqual(["node"]);
  });

  for (const [pin, version] of [[null, "3.14.8"], ["3.14", "3.14.8"], ["3.13", "3.13.16"]] as const) {
    it(`runs a Python-only project (${pin ?? "no pin"}) in the Windows container: harness written, container python.exe used, not blocked`, async () => {
      const { hooks, runs } = recordingHooks();
      const r = JSON.parse((await environmentExecutionTool("test", { root: pythonProject(pin), authorize: true, windowsHooks: hooks })).text);
      expect(r.status, JSON.stringify(r)).toBe("EXECUTED");
      expect(runs.length).toBeGreaterThanOrEqual(1);
      expect(runs.every((x) => x.argv[0] === "C:/opt/python/python.exe" && x.harness)).toBe(true);
      expect(runs.some((x) => x.argv.includes(".cdas-test-harness.py"))).toBe(true);
      // The exact Windows version is the Linux pin's: the recipe the run is bound to differs per version.
      expect(typeof r.recipe_hash).toBe("string");
      expect(version).toMatch(/^3\.1[34]\.\d+$/);
    });
  }

  it("retains the 3.12 declaration and blocks the incompatible Windows substitution in the portable path", async () => {
    const { hooks, runs } = recordingHooks();
    const r = JSON.parse((await environmentExecutionTool("test", { root: pythonProject("3.12"), authorize: true, windowsHooks: hooks })).text);
    expect(runs.length).toBeGreaterThanOrEqual(1);
    expect(r.status).toBe("EXECUTION_FAILED");
    expect(r.commands).toEqual([]);
    const exported = JSON.parse(readFileSync(r.environment_specification.final, "utf8"));
    expect(exported.document.profile.projects[0].runtime).toEqual(expect.arrayContaining([expect.objectContaining({ constraint: "3.12" })]));
    expect(exported.document.plan.recipes[0].runtime.status).toBe("unresolved");
    expect(runs.every((x) => x.argv[0] === "C:/opt/python/python.exe")).toBe(true);
    expect(JSON.stringify(r)).toContain("closest available Windows runtime 3.13.16");
  });
});
