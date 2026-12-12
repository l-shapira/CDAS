import { afterEach, describe, expect, it } from "vitest";
import { lstatSync, mkdirSync, mkdtempSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stageWorkspaceLinks } from "../src/environment-execution.js";

/**
 * The project's own workspace packages (node_modules/@w/core -> packages/core) are "link" entries in package-lock.json. No tarball exists for them,
 * so the staging step must make the same relative links npm would, or the project's compiler cannot find its own packages.
 */

const made: string[] = [];
afterEach(() => { while (made.length) rmSync(made.pop()!, { recursive: true, force: true }); });

function workspace(packages: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), "cdas-wslinks-"));
  made.push(dir);
  mkdirSync(join(dir, "packages", "core"), { recursive: true });
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "mono" }, ...packages } }));
  return dir;
}

describe("stageWorkspaceLinks", () => {
  it("makes a relative folder link for each workspace link in the lock", () => {
    const dir = workspace({ "node_modules/@w/core": { resolved: "packages/core", link: true } });
    expect(stageWorkspaceLinks(dir, "package-lock.json")).toBe(1);
    const link = join(dir, "node_modules", "@w", "core");
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(readlinkSync(link).replace(/\\/g, "/")).toBe("../../packages/core");
  });

  it("refuses a target outside the project, an absolute target and a missing target, and makes nothing", () => {
    const dir = workspace({
      "node_modules/@w/up": { resolved: "../outside", link: true },
      "node_modules/@w/abs": { resolved: "/etc", link: true },
      "node_modules/@w/gone": { resolved: "packages/missing", link: true },
    });
    expect(stageWorkspaceLinks(dir, "package-lock.json")).toBe(0);
  });

  it("ignores registry packages and entries that are not plain node_modules names", () => {
    const dir = workspace({
      "node_modules/zod": { version: "4.0.0", resolved: "https://registry.npmjs.org/zod/-/zod-4.0.0.tgz" },
      "node_modules/a/node_modules/b": { resolved: "packages/core", link: true },
    });
    expect(stageWorkspaceLinks(dir, "package-lock.json")).toBe(0);
  });

  it("does not replace something that is already there, and survives a missing or invalid lock", () => {
    const dir = workspace({ "node_modules/@w/core": { resolved: "packages/core", link: true } });
    mkdirSync(join(dir, "node_modules", "@w", "core"), { recursive: true });
    expect(stageWorkspaceLinks(dir, "package-lock.json")).toBe(0);
    expect(stageWorkspaceLinks(dir, "nope/package-lock.json")).toBe(0);
    writeFileSync(join(dir, "package-lock.json"), "{ not json");
    expect(stageWorkspaceLinks(dir, "package-lock.json")).toBe(0);
    expect(stageWorkspaceLinks("", "package-lock.json")).toBe(0);
  });
});
