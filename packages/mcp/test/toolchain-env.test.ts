import { describe, expect, it } from "vitest";
import { detectToolchainEnv, safeScriptPath, TOOLCHAIN_ENV_VALUES, MAX_PACKAGE_JSON_FILES, MAX_TEXT_BYTES } from "../src/toolchain-env.js";

const files = (m: Record<string, string>) => (p: string): string | null => (p in m ? m[p]! : null);

describe("toolchain env detection (Task 7)", () => {
  it("finds the names in a script file named by the test chain and sets all three fixed values", () => {
    const r = detectToolchainEnv(["package.json"], files({
      "package.json": JSON.stringify({ scripts: { "build:roslyn": "node scripts/build-roslyn.mjs", test: "npm run build:roslyn && tsc -b && vitest run" } }),
      "scripts/build-roslyn.mjs": "const c = process.env.CDAS_CACHE_ROOT;",
    }));
    expect(r.env).toEqual({ ...TOOLCHAIN_ENV_VALUES });
    expect(r.env_names).toEqual(["CDAS_CACHE_ROOT", "DOTNET_CLI_HOME", "NUGET_PACKAGES"]);
    expect(r.found_in).toEqual(["scripts/build-roslyn.mjs"]);
    expect(r.notes.join(" ")).toContain("fixed folders inside the sandbox");
  });

  it("finds a name written in the script text itself", () => {
    const r = detectToolchainEnv(["package.json"], files({ "package.json": JSON.stringify({ scripts: { build: "cross-env NUGET_PACKAGES=x tsc" } }) }));
    expect(r.env_names.length).toBe(3);
    expect(r.found_in).toEqual(["package.json scripts.build"]);
  });

  it("negative: a project that never names the variables gets nothing, and a script outside the build/test chain is ignored", () => {
    const r = detectToolchainEnv(["package.json"], files({
      "package.json": JSON.stringify({ scripts: { test: "vitest run", other: "node x.mjs" } }),
      "x.mjs": "process.env.CDAS_CACHE_ROOT",
    }));
    expect(r.env).toEqual({});
    expect(r.env_names).toEqual([]);
  });

  it("resolves script files relative to a nested package.json", () => {
    const r = detectToolchainEnv(["pkg/package.json"], files({
      "pkg/package.json": JSON.stringify({ scripts: { test: "node tools/t.js" } }),
      "pkg/tools/t.js": "DOTNET_CLI_HOME",
    }));
    expect(r.found_in).toEqual(["pkg/tools/t.js"]);
  });

  it("does not loop on scripts that call each other", () => {
    const r = detectToolchainEnv(["package.json"], files({ "package.json": JSON.stringify({ scripts: { build: "npm run test", test: "npm run build" } }) }));
    expect(r.env).toEqual({});
  });

  it("invalid JSON, wrong types and unreadable files are noted and logged, never thrown", () => {
    expect(() => detectToolchainEnv(["package.json"], files({ "package.json": "{not json" }))).not.toThrow();
    const bad = detectToolchainEnv(["package.json"], files({ "package.json": "{not json" }));
    expect(bad.notes.join(" ")).toContain("not valid JSON");
    const arr = detectToolchainEnv(["package.json"], files({ "package.json": JSON.stringify({ scripts: [] }) }));
    expect(arr.notes.join(" ")).toContain('"scripts" is not an object');
    const nonString = detectToolchainEnv(["package.json"], files({ "package.json": JSON.stringify({ scripts: { test: 5 } }) }));
    expect(nonString.env).toEqual({});
    const thrower = detectToolchainEnv(["package.json"], () => { throw new Error("disk"); });
    expect(thrower.env).toEqual({});
    const notText = detectToolchainEnv(["package.json"], (() => 42) as unknown as (p: string) => string | null);
    expect(notText.env).toEqual({});
  });

  it("invalid arguments return an empty result with a note", () => {
    const r = detectToolchainEnv("x" as unknown as string[], files({}));
    expect(r.env).toEqual({});
    expect(r.notes.join(" ")).toContain("invalid input");
    expect(detectToolchainEnv(["package.json"], undefined as unknown as (p: string) => string | null).env).toEqual({});
  });

  it("bounds: too many package.json files and oversize files are skipped with a note", () => {
    const many = Array.from({ length: MAX_PACKAGE_JSON_FILES + 5 }, (_, i) => `p${i}/package.json`);
    expect(detectToolchainEnv(many, files({})).notes.join(" ")).toContain(`first ${MAX_PACKAGE_JSON_FILES}`);
    const big = "x".repeat(MAX_TEXT_BYTES + 1);
    const r = detectToolchainEnv(["package.json"], files({ "package.json": JSON.stringify({ scripts: { test: "node a.js" } }), "a.js": big + "CDAS_CACHE_ROOT" }));
    expect(r.env).toEqual({});
    expect(r.notes.join(" ")).toContain("larger than");
  });

  it("only plain relative paths inside the project are followed", () => {
    expect(safeScriptPath("scripts/a.mjs")).toBe("scripts/a.mjs");
    expect(safeScriptPath("./a.mjs")).toBe("a.mjs");
    for (const bad of ["../a.mjs", "/etc/x.js", "C:/x.js", "a\\b.js", "node_modules/x/y.js", "", "a/../b.js", "a\0b.js", 5, null]) expect(safeScriptPath(bad)).toBeNull();
    const r = detectToolchainEnv(["package.json"], files({ "package.json": JSON.stringify({ scripts: { test: "node ../outside.js" } }), "../outside.js": "CDAS_CACHE_ROOT" }));
    expect(r.env).toEqual({});
  });
});
