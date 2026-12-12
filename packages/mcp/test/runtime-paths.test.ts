import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import { applyRuntimeTempEnvironment, assertRuntimeStorageOutsideReview, createRuntimeStorageContext, defaultTempRoot, ensureRuntimeDirectory, ensureRuntimeStorage, resolveTempRoot, runtimeStorageDiagnostics, userConfigPath, userDataRoot } from "../src/runtime-paths.js";
import { resolveCacheRoot } from "../src/cache-root.js";
import { scratchLocation } from "../src/sandbox.js";
import { memoryLocation } from "../src/context.js";
import { captureStage0 } from "../src/stage0.js";

const base = join(process.env.CDAS_TEST_TEMP_ROOT!, `runtime-paths-${randomUUID()}`);
mkdirSync(base, { recursive: true });

describe("portable runtime paths", () => {
  it("uses platform user locations for configuration and data", () => {
    expect(userConfigPath({ APPDATA: "Q:\\Users\\u\\Roaming" }, "win32", "Q:\\Users\\u")).toBe("Q:\\Users\\u\\Roaming\\CDAS\\config.json");
    expect(userDataRoot({ LOCALAPPDATA: "Q:\\Users\\u\\Local" }, "win32", "Q:\\Users\\u")).toBe("Q:\\Users\\u\\Local\\CDAS");
    expect(userConfigPath({ XDG_CONFIG_HOME: "/home/u/config" }, "linux", "/home/u")).toBe("/home/u/config/cdas/config.json");
    expect(userConfigPath({}, "darwin", "/Users/u")).toBe("/Users/u/Library/Application Support/CDAS/config.json");
  });

  it("does not let launch-directory changes affect cache, memory, or scratch defaults", () => {
    const env = { CDAS_TEMP_DIR: join(base, "user selected temp") };
    const expected = join(env.CDAS_TEMP_DIR, "cache");
    expect(resolveCacheRoot(env)).toBe(expected);
    expect(scratchLocation(undefined, env)).toBe(join(expected, "sandbox"));
    expect(memoryLocation(undefined)).toEqual({ dir: join(userDataRoot(), "memory"), source: "user-default" });
    expect(defaultTempRoot({ XDG_DATA_HOME: "/xdg/data" }, "linux", "/home/u")).toBe("/xdg/data/cdas/temp");
  });

  it("rejects relative selected temp paths and verifies writable storage without fallback", () => {
    expect(() => resolveTempRoot({ CDAS_TEMP_DIR: "relative-temp" }, "linux", "/home/u")).toThrow(/CDAS_TEMP_DIR must be an absolute path/);
    const path = ensureRuntimeDirectory(join(base, "unicode space Ω"), "test scratch");
    expect(existsSync(path)).toBe(true);
    const marker = join(path, "kept-by-test.txt");
    writeFileSync(marker, "content");
    expect(readFileSync(marker, "utf8")).toBe("content");
  });

  it("reports canonical storage paths and best-effort free space without changing path selection", () => {
    const root = ensureRuntimeDirectory(join(base, "diagnostics"), "test storage");
    const paths = { temp: root, cache: root, scratch: root, reports: root, memory: root };
    const diagnostics = runtimeStorageDiagnostics(paths);
    expect(diagnostics.paths).toEqual(paths);
    expect(Object.keys(diagnostics.free_bytes).sort()).toEqual(["cache", "memory", "reports", "scratch", "temp"]);
    expect(Object.values(diagnostics.free_bytes).every((n) => n === null || (Number.isSafeInteger(n) && n >= 0))).toBe(true);
  });

  it("records the resolved storage contract in Stage 0 and its artifact", () => {
    const root = join(base, "stage0-repository");
    mkdirSync(root, { recursive: true });
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0" }));
    writeFileSync(join(root, "index.js"), "module.exports = 1;\n");
    const paths = ensureRuntimeStorage({ temp: join(base, "temp"), cache: join(base, "cache"), scratch: join(base, "scratch"), reports: join(base, "reports"), memory: join(base, "memory") });
    const context = createRuntimeStorageContext(paths, "test-config");
    const doc = captureStage0(root, [], 0, undefined, context);
    expect(doc.runtime_storage).toEqual(context);
    expect(JSON.parse(readFileSync(doc.artifact_path, "utf8")).runtime_storage).toEqual(context);
    expect(doc.artifact_path.startsWith(paths.cache)).toBe(true);
  });

  it("refuses to write CDAS storage inside the reviewed project", () => {
    const root = join(base, "contained-project");
    const nested = join(root, ".cdas-temp");
    const paths = ensureRuntimeStorage({ temp: nested, cache: join(nested, "cache"), scratch: join(nested, "workspaces"), reports: join(nested, "reports"), memory: join(nested, "memory") });
    expect(() => assertRuntimeStorageOutsideReview(paths, root)).toThrow(/inside reviewed repository/);
  });

  it("keeps Node's OS temp resolver inside the Vitest-selected CDAS test root", () => {
    expect(process.env.TEMP).toBe(process.env.CDAS_TEST_TEMP_ROOT);
    expect(process.env.TMP).toBe(process.env.CDAS_TEST_TEMP_ROOT);
    expect(process.env.TMPDIR).toBe(process.env.CDAS_TEST_TEMP_ROOT);
    expect(tmpdir()).toBe(process.env.CDAS_TEST_TEMP_ROOT);
    expect(process.env.CDAS_CACHE_ROOT).toBe(join(process.env.CDAS_TEST_TEMP_ROOT!, "cache"));
  });

  it("redirects host temp variables to the selected CDAS temp root", () => {
    const env: NodeJS.ProcessEnv = {};
    const root = join(base, "selected temp Ω");
    applyRuntimeTempEnvironment(env, root);
    expect(env.CDAS_TEMP_DIR).toBe(root);
    expect(env.TEMP).toBe(root);
    expect(env.TMP).toBe(root);
    expect(env.TMPDIR).toBe(root);
    expect(() => applyRuntimeTempEnvironment(env, "relative-temp")).toThrow(/absolute path/);
  });
});
