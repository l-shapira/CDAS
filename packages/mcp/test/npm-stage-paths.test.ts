import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { EnvRecipeV1 } from "@cdas/runner";
import { stageOfflineNpmPackages } from "../src/environment-execution.js";

const base = join(tmpdir(), "npm-stage-paths-test");

/** Writes a one-package tarball (npm layout: everything under "package/") and returns its bytes' location. */
function makeTarball(work: string, tag: string, manifest: Record<string, unknown>, out: string): void {
  const src = join(work, `src-${tag}`);
  mkdirSync(join(src, "package"), { recursive: true });
  writeFileSync(join(src, "package", "package.json"), JSON.stringify(manifest));
  writeFileSync(join(src, "package", "cli.js"), "// fixture\n");
  // tar writes to stdout and runs inside the source folder, so no "E:\..." path reaches it (a GNU tar on PATH reads "E:" as a remote host)
  writeFileSync(out, execFileSync("tar", ["-czf", "-", "package"], { cwd: src, maxBuffer: 16 * 1024 * 1024 }));
}

const recipeOf = (packages: Array<{ name: string; version: string; sha512: string; paths?: string[] }>): EnvRecipeV1 => ({
  ecosystems: [{ name: "node", requirements: [], packageSets: [{ manager: "npm@10.0.0", projectIdentity: "package-lock.json", sha256: "0".repeat(64), registryPolicyId: "cdas.registry.npm.v1",
    packages: packages.map((p) => ({ ...p, url: `https://registry.npmjs.org/${p.name}/-/${p.name}-${p.version}.tgz` })) }] }],
}) as unknown as EnvRecipeV1;

describe("stageOfflineNpmPackages with lock paths", () => {
  it("keeps two versions of one package in their own folders, each with its own .bin", () => {
    mkdirSync(base, { recursive: true });
    const work = mkdtempSync(join(base, "t-"));
    try {
      const envDir = join(work, "env");
      mkdirSync(join(envDir, "packages", "npm"), { recursive: true });
      const sha6 = "a".repeat(128), sha8 = "b".repeat(128);
      makeTarball(work, "6", { name: "ajv", version: "6.15.0" }, join(envDir, "packages", "npm", `${sha6}.tgz`));
      makeTarball(work, "8", { name: "ajv", version: "8.20.0", bin: { ajv: "cli.js" } }, join(envDir, "packages", "npm", `${sha8}.tgz`));
      const workspace = join(work, "ws");
      mkdirSync(workspace);
      // The lock is sorted by path, so the nested 8.20.0 is staged after the top-level 6.15.0: it must not overwrite it.
      stageOfflineNpmPackages(workspace, envDir, recipeOf([
        { name: "ajv", version: "6.15.0", sha512: sha6, paths: ["node_modules/ajv"] },
        { name: "ajv", version: "8.20.0", sha512: sha8, paths: ["node_modules/ajv-formats/node_modules/ajv", "node_modules/other/node_modules/ajv"] },
      ]));
      const versionAt = (p: string): string => (JSON.parse(readFileSync(join(workspace, ...p.split("/"), "package.json"), "utf8")) as { version: string }).version;
      expect(versionAt("node_modules/ajv")).toBe("6.15.0");
      expect(versionAt("node_modules/ajv-formats/node_modules/ajv")).toBe("8.20.0");
      expect(versionAt("node_modules/other/node_modules/ajv")).toBe("8.20.0");
      expect(existsSync(join(workspace, "node_modules", ".bin", "ajv"))).toBe(false); // the top-level 6.15.0 has no bin
      expect(existsSync(join(workspace, "node_modules", "ajv-formats", "node_modules", ".bin", "ajv"))).toBe(true);
    } finally { rmSync(work, { recursive: true, force: true }); }
  });

  it("a recipe without paths (cached before this change) still stages at the top-level folder", () => {
    mkdirSync(base, { recursive: true });
    const work = mkdtempSync(join(base, "t-"));
    try {
      const envDir = join(work, "env");
      mkdirSync(join(envDir, "packages", "npm"), { recursive: true });
      const sha = "c".repeat(128);
      makeTarball(work, "x", { name: "left-pad", version: "1.3.0" }, join(envDir, "packages", "npm", `${sha}.tgz`));
      const workspace = join(work, "ws");
      mkdirSync(workspace);
      stageOfflineNpmPackages(workspace, envDir, recipeOf([{ name: "left-pad", version: "1.3.0", sha512: sha }]));
      expect(existsSync(join(workspace, "node_modules", "left-pad", "package.json"))).toBe(true);
    } finally { rmSync(work, { recursive: true, force: true }); }
  });
});
