import { testTempPath } from "../../store/test/helpers.js";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { discoverEnvironment, resolveEnvironment } from "@cdas/runner";
import { planTestHarness, writeTestHarness } from "../src/environment-execution.js";

const ROOT = testTempPath(import.meta.url, "harness-tests");
const plan = (files: Record<string, string>) => {
  const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? "" }), (p) => files[p] ?? null);
  return planTestHarness(resolution, Object.keys(files).sort(), undefined, (p) => files[p] ?? null);
};
const pkg = (build: string, extra: Record<string, unknown> = {}) => JSON.stringify({ name: "x", version: "1.0.0", scripts: { build }, ...extra });
const lock = JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x", version: "1.0.0" } } });

describe("the generated Node test script follows the project's own build settings", () => {
  it("noEmit plus a bundler: no per-file compiled module is expected, the build output folder is checked instead", () => {
    const h = plan({ "web/package.json": pkg("tsc --noEmit && vite build"), "web/package-lock.json": lock, "web/tsconfig.json": '{ /* comment */ "compilerOptions": { "noEmit": true, }, "include": ["src"] }', "web/src/a.ts": "export const a = 1;\n" });
    expect(h?.inspected_modules).toEqual([]);
    expect(h?.build_outputs).toEqual([["web/dist", "web/build", "web/out"]]);
  });
  it("outDir and rootDir decide where each compiled file is expected; no outDir means next to the source", () => {
    const base = (tsconfig: string) => ({ "package.json": pkg("tsc"), "package-lock.json": lock, "tsconfig.json": tsconfig, "src/a.ts": "export const a = 1;\n" });
    expect(plan(base('{"compilerOptions":{"outDir":"./build"}}'))?.inspected_modules).toEqual(["build/a.js"]);
    expect(plan(base('{"compilerOptions":{"outDir":"out","rootDir":"."}}'))?.inspected_modules).toEqual(["out/src/a.js"]);
    expect(plan(base('{"compilerOptions":{}}'))?.inspected_modules).toEqual(["src/a.js"]);
  });
});

describe("running the generated script", () => {
  const run = (files: Record<string, string>, harness: Parameters<typeof writeTestHarness>[1]) => {
    mkdirSync(ROOT, { recursive: true });
    const dir = mkdtempSync(join(ROOT, "h-"));
    try {
      for (const [p, t] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), t); }
      writeTestHarness(dir, harness);
      try { return { code: 0, out: execFileSync(process.execPath, [".cdas-test-harness.cjs"], { cwd: dir, encoding: "utf8", stdio: "pipe" }) }; }
      catch (e) { const x = e as { status: number; stdout: string; stderr: string }; return { code: x.status, out: x.stdout + x.stderr }; }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };
  const h = (o: Partial<Parameters<typeof writeTestHarness>[1]>) => ({ generated: true, harness_path: ".cdas-test-harness.cjs", discovered_runners: [], inspected_modules: [], ...o });

  it("a browser-only script is syntax-checked, not failed; a script with a real error still fails", () => {
    const ok = run({ "ui/editor.js": "const c = window.color;\nfunction f() { return c; }\n" }, h({ inspected_modules: ["ui/editor.js"] }));
    expect(ok.code).toBe(0);
    expect(ok.out).toContain("syntax verified, not run in Node");
    const bad = run({ "ui/editor.js": "const c = window.color;\nfunction f( {\n" }, h({ inspected_modules: ["ui/editor.js"] }));
    expect(bad.code).not.toBe(0);
    const real = run({ "lib/a.js": "throw new Error('boom');\n" }, h({ inspected_modules: ["lib/a.js"] }));
    expect(real.code).not.toBe(0);
  });
  it("loads ES modules and CommonJS alike", () => {
    const r = run({ "package.json": '{"type":"module"}', "src/esm.js": "export const a = 1;\n", "src/cjs.cjs": "module.exports = { b: 2 };\n" }, h({ inspected_modules: ["src/cjs.cjs", "src/esm.js"] }));
    expect(r.code).toBe(0);
    expect(r.out).toContain("Completed 2 verification check(s)");
  });
  it("checks the bundled build output folder, and fails when the build wrote nothing", () => {
    expect(run({ "web/dist/assets/index.js": "x" }, h({ build_outputs: [["web/dist", "web/build"]] })).code).toBe(0);
    const none = run({ "web/readme.txt": "x" }, h({ build_outputs: [["web/dist", "web/build"]] }));
    expect(none.code).not.toBe(0);
    expect(none.out).toContain("The build wrote no files");
  });
});

describe("a command-line script that exits while loading", () => {
  it("is syntax-checked, not failed, and a real load error still fails", () => {
    const run = (files: Record<string, string>) => {
      const dir = mkdtempSync(join(testTempPath(import.meta.url, "harness-tests"), "c-"));
      try {
        for (const [p, t] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), t); }
        writeTestHarness(dir, { generated: true, harness_path: ".cdas-test-harness.cjs", discovered_runners: [], inspected_modules: Object.keys(files) });
        try { return { code: 0, out: execFileSync(process.execPath, [".cdas-test-harness.cjs"], { cwd: dir, encoding: "utf8", stdio: "pipe" }) }; }
        catch (e) { const x = e as { status: number; stdout: string; stderr: string }; return { code: x.status, out: x.stdout + x.stderr }; }
      } finally { rmSync(dir, { recursive: true, force: true }); }
    };
    const cli = run({ "tools/audit.js": "if (process.argv.length < 3) { console.error('usage: node audit.js <file>'); process.exit(2); }\n" });
    expect(cli.code).toBe(0);
    expect(cli.out).toContain("Command-line script (it exits with code 2");
    expect(run({ "tools/audit.js": "if (process.argv.length < 3) { process.exit(2); }\nfunction f( {\n" }).code).not.toBe(0);
  });
});

describe("files that cannot run here are syntax-checked with a plain reason", () => {
  const run = (files: Record<string, string>) => {
    mkdirSync(ROOT, { recursive: true });
    const dir = mkdtempSync(join(ROOT, "r-"));
    try {
      for (const [p, t] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), t); }
      writeTestHarness(dir, { generated: true, harness_path: ".cdas-test-harness.cjs", discovered_runners: [], inspected_modules: Object.keys(files).filter((f) => f.endsWith(".js")), });
      try { return { code: 0, out: execFileSync(process.execPath, [".cdas-test-harness.cjs"], { cwd: dir, encoding: "utf8", stdio: "pipe" }) }; }
      catch (e) { const x = e as { status: number; stdout: string; stderr: string }; return { code: x.status, out: x.stdout + x.stderr }; }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };
  it("a test-runner file, a Windows-and-Chrome script, an argument script and a page script are not failures", () => {
    const r = run({
      "a.js": "module.exports = 1;\n",
      "t/x.test.js": "describe('x', () => { it('y', () => {}); });\n",
      "t/cdp.js": "process.env.LOCALAPPDATA; throw new Error('no chrome here');\n",
      "t/render.js": "const files = process.argv.slice(2);\nrequire('path').join(files[0]);\n",
      "t/ad.js": "fbq('init', 1); const w = window;\n",
    });
    expect(r.code).toBe(0);
    expect(r.out).toContain("NOT-RUN (test-runner file, needs its test runner)");
    expect(r.out).toContain("NOT-RUN (needs Windows and Chrome)");
    expect(r.out).toContain("NOT-RUN (command-line script, needs arguments)");
    expect(r.out).toContain("NOT-RUN (browser script, needs a page or another script to define: fbq is not defined)");
  });
  it("an error that arrives after the file has loaded is counted against that file", () => {
    const late = run({ "a.js": "module.exports = 1;", "t/cap.js": "(async () => { const u = location.href; })();" });
    expect(late.code).toBe(0);
    expect(late.out).toContain("Browser script (location is not defined)");
    const bad = run({ "a.js": "module.exports = 1;", "t/cap.js": "setTimeout(() => { throw new Error(\"late boom\"); }, 1);" });
    expect(bad.code).not.toBe(0);
    expect(bad.out).toContain("Module t/cap.js failed to load: late boom");
  });
  it("a broken file still fails, and a missing package says whether anything declares it", () => {
    expect(run({ "t/cdp.js": "process.env.LOCALAPPDATA;\nfunction f( {\n" }).code).not.toBe(0);
    const undeclared = run({ "t/a.js": "require('jsdom');\n" });
    expect(undeclared.code).not.toBe(0);
    expect(undeclared.out).toContain("requires the package 'jsdom', which is not declared in any package.json above this file and not installed");
    const declared = run({ "package.json": '{"devDependencies":{"jsdom":"1"}}', "t/a.js": "require('jsdom');\n" });
    expect(declared.out).toContain("declared in a package.json but not installed");
  });
});

describe("every failure is listed, not just the first", () => {
  it("checks all modules and names each failing one at the end", () => {
    const dir = mkdtempSync(join(testTempPath(import.meta.url, "harness-tests"), "f-"));
    try {
      const files: Record<string, string> = { "a.js": "module.exports = 1;\n", "b.js": "require('./missing-file');\n", "c.js": "throw new Error('boom');\n" };
      for (const [p, t] of Object.entries(files)) writeFileSync(join(dir, p), t);
      writeTestHarness(dir, { generated: true, harness_path: ".cdas-test-harness.cjs", discovered_runners: [], inspected_modules: ["a.js", "b.js", "c.js", "gone.js"] });
      let out = ""; let code = 0;
      try { execFileSync(process.execPath, [".cdas-test-harness.cjs"], { cwd: dir, encoding: "utf8", stdio: "pipe" }); } catch (e) { const x = e as { status: number; stdout: string; stderr: string }; code = x.status; out = x.stdout + x.stderr; }
      expect(code).toBe(1);
      expect(out).toContain("3 failure(s), 1 check(s) passed");
      expect(out).toContain("Module b.js failed to load");
      expect(out).toContain("Module c.js failed to load: boom");
      expect(out).toContain("Expected compiled module not found: gone.js");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
