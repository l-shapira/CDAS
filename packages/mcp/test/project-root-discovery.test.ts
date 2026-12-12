import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverProjectRoot } from "../src/server.js";

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

describe("parent project root discovery", () => {
  it("binds a source subdirectory to its ancestor CMake project and preserves findings scope", () => {
    const root = mkdtempSync(join(tmpdir(), "cdas-project-root-"));
    roots.push(root);
    mkdirSync(join(root, "src", "engine"), { recursive: true });
    writeFileSync(join(root, "CMakeLists.txt"), "project(example LANGUAGES CXX)\n");
    expect(discoverProjectRoot(join(root, "src"))).toEqual({ root, findingsPath: "src" });
    expect(discoverProjectRoot(join(root, "src", "engine"))).toEqual({ root, findingsPath: "src/engine" });
  });

  it("keeps a supplied root that already has a project declaration", () => {
    const root = mkdtempSync(join(tmpdir(), "cdas-project-root-"));
    roots.push(root);
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "CMakeLists.txt"), "project(example LANGUAGES CXX)\n");
    expect(discoverProjectRoot(join(root, "src"))).toEqual({ root: join(root, "src") });
  });
});
