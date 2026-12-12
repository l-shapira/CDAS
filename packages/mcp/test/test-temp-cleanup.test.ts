import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { beginTestTempCleanup, toolCacheRoots } from "../src/test-temp-cleanup.js";

describe("system temp cleanup", () => {
  it("removes new CDAS entries while preserving existing and unrelated entries", () => {
    const root = mkdtempSync(join(process.env.CDAS_TEST_TEMP_ROOT!, "cleanup-"));
    try {
      mkdirSync(join(root, "cdas-existing"));
      const cleanup = beginTestTempCleanup([root]);
      mkdirSync(join(root, "cdas-new"));
      writeFileSync(join(root, "cdas-new", "artifact"), "test");
      writeFileSync(join(root, "cdas-new.tmp"), "test");
      writeFileSync(join(root, "other-app.tmp"), "keep");
      cleanup();
      expect(existsSync(join(root, "cdas-new"))).toBe(false);
      expect(existsSync(join(root, "cdas-new.tmp"))).toBe(false);
      expect(existsSync(join(root, "cdas-existing"))).toBe(true);
      expect(existsSync(join(root, "other-app.tmp"))).toBe(true);
      cleanup();
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
  it("unlinks a junction without deleting its target", () => {
    const root = mkdtempSync(join(process.env.CDAS_TEST_TEMP_ROOT!, "cleanup-link-"));
    try {
      const target = join(root, "external");
      mkdirSync(target);
      writeFileSync(join(target, "keep"), "keep");
      const cleanup = beginTestTempCleanup([root]);
      symlinkSync(target, join(root, "cdas-link"), process.platform === "win32" ? "junction" : "dir");
      cleanup();
      expect(existsSync(join(root, "cdas-link"))).toBe(false);
      expect(existsSync(join(target, "keep"))).toBe(true);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
  it("cleans build, Docker, npm and compiler leftovers inside existing temp folders", () => {
    const root = mkdtempSync(join(process.env.CDAS_TEST_TEMP_ROOT!, "cleanup-tools-"));
    try {
      const names = ["build", "DockerDesktopUpdates", "npm-cache", "node-compile-cache", "vite-cache", "rolldown-build", "MSBuildTempiamtheuser", "NuGetScratchuser"];
      for (const name of names) {
        mkdirSync(join(root, name));
        writeFileSync(join(root, name, "existing"), "keep");
      }
      const cleanup = beginTestTempCleanup([root]);
      for (const name of names) {
        mkdirSync(join(root, name, "new-subdir"));
        writeFileSync(join(root, name, "new-subdir", "artifact"), "remove");
      }
      mkdirSync(join(root, "npm-new"));
      mkdirSync(join(root, "reports"));
      writeFileSync(join(root, "reports", "report.txt"), "keep");
      writeFileSync(join(root, "cdas-report-result.txt"), "keep");
      cleanup();
      for (const name of names) {
        expect(existsSync(join(root, name, "existing"))).toBe(true);
        expect(existsSync(join(root, name, "new-subdir"))).toBe(false);
      }
      expect(existsSync(join(root, "npm-new"))).toBe(false);
      expect(existsSync(join(root, "reports", "report.txt"))).toBe(true);
      expect(existsSync(join(root, "cdas-report-result.txt"))).toBe(true);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
  it("cleans new AppData cache entries and preserves existing cache data and external junction targets", () => {
    const root = mkdtempSync(join(process.env.CDAS_TEST_TEMP_ROOT!, "cleanup-cache-"));
    try {
      const cache = join(root, "appdata-cache");
      const external = join(root, "external");
      mkdirSync(cache);
      mkdirSync(external);
      writeFileSync(join(cache, "existing"), "keep");
      writeFileSync(join(external, "keep"), "keep");
      symlinkSync(external, join(cache, "existing-link"), process.platform === "win32" ? "junction" : "dir");
      const cleanup = beginTestTempCleanup([], [cache]);
      writeFileSync(join(cache, "new-file"), "remove");
      writeFileSync(join(external, "new-file"), "keep");
      mkdirSync(join(cache, "new-dir"));
      symlinkSync(external, join(cache, "new-dir", "nested-link"), process.platform === "win32" ? "junction" : "dir");
      cleanup();
      expect(existsSync(join(cache, "new-file"))).toBe(false);
      expect(existsSync(join(cache, "new-dir"))).toBe(false);
      expect(existsSync(join(cache, "existing"))).toBe(true);
      expect(existsSync(join(external, "keep"))).toBe(true);
      expect(existsSync(join(external, "new-file"))).toBe(true);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
  it("selects disposable tool caches without selecting Docker data or settings", () => {
    const root = process.env.CDAS_TEST_TEMP_ROOT!;
    const paths = toolCacheRoots({ LOCALAPPDATA: root, npm_config_cache: join(root, "custom-npm"), NODE_COMPILE_CACHE: join(root, "compiler") });
    expect(paths).not.toContain(join(root, "npm-cache", "_cacache"));
    expect(paths).toContain(join(root, "custom-npm", "_npx"));
    expect(paths).toContain(join(root, "compiler"));
    expect(paths.some(path => /docker/i.test(path.slice(root.length)))).toBe(false);
  });
});
