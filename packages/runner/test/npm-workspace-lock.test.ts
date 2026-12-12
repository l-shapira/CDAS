import { describe, expect, it } from "vitest";
import { parseNpmPackageLock } from "../src/env-npm-lock.js";

const INTEG = `sha512-${Buffer.alloc(64, 7).toString("base64")}`;
const lock = JSON.stringify({
  name: "mono", version: "1.0.0", lockfileVersion: 3,
  packages: {
    "": { name: "mono", version: "1.0.0", workspaces: ["packages/*"] },
    "node_modules/@w/core": { resolved: "packages/core", link: true },
    "packages/core": { name: "@w/core", version: "0.0.0", dependencies: { "left-pad": "1.3.0" } },
    "node_modules/left-pad": { version: "1.3.0", resolved: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", integrity: INTEG },
  },
});

describe("npm workspaces lock", () => {
  it("treats workspace members and their links as the project's own code and locks only registry packages", () => {
    const out = parseNpmPackageLock(lock);
    expect(out.ok).toBe(true);
    if (out.ok) expect(out.packages.map((p) => p.name)).toEqual(["left-pad"]);
  });

  it("still rejects a registry-looking entry with a missing integrity value", () => {
    const bad = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/x": { version: "1.0.0", resolved: "https://registry.npmjs.org/x/-/x-1.0.0.tgz" } } });
    expect(parseNpmPackageLock(bad).ok).toBe(false);
  });
});
