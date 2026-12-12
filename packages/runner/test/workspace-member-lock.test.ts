import { describe, expect, it } from "vitest";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment, workspaceRootLock } from "../src/env-resolve.js";

/**
 * A package inside an npm workspace has no lock file of its own: the workspace root's lock records it. CDAS must not try to download
 * a dependency list for it (it would look the project's own @scope packages up on the registry and get a 404).
 */

const INTEG = `sha512-${Buffer.alloc(64, 7).toString("base64")}`;
const rootPkg = (extra: Record<string, unknown> = {}): string => JSON.stringify({ name: "mono", private: true, workspaces: ["packages/*"], devDependencies: { typescript: "6.0" }, ...extra });
const corePkg = JSON.stringify({ name: "@w/core", version: "0.0.0", dependencies: { zod: "^4.0.0" } });
const appPkg = JSON.stringify({ name: "@w/app", version: "0.0.0", dependencies: { "@w/core": "^0.0.0" } });
const lockText = (appDeps: Record<string, string> = { "@w/core": "^0.0.0" }): string => JSON.stringify({
  name: "mono", lockfileVersion: 3,
  packages: {
    "": { name: "mono", workspaces: ["packages/*"], devDependencies: { typescript: "6.0" } },
    "packages/core": { name: "@w/core", version: "0.0.0", dependencies: { zod: "^4.0.0" } },
    "packages/app": { name: "@w/app", version: "0.0.0", dependencies: appDeps },
    "node_modules/zod": { version: "4.0.0", resolved: "https://registry.npmjs.org/zod/-/zod-4.0.0.tgz", integrity: INTEG },
  },
});

const resolve = (files: Record<string, string>) => {
  const read = (p: string): string | null => files[p] ?? null;
  const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? "" });
  return { discovery, resolution: resolveEnvironment(discovery, read), read };
};

describe("workspace members are covered by the root lock", () => {
  it("a member whose entry in the root lock matches its package.json needs no dependency list", () => {
    const { resolution } = resolve({ "package.json": rootPkg(), "package-lock.json": lockText(), "packages/core/package.json": corePkg, "packages/app/package.json": appPkg });
    const byId = new Map(resolution.units.map((u) => [u.id, u]));
    expect(byId.get("node:package.json")?.dependencies.status).toBe("EVIDENCE_AVAILABLE");
    for (const id of ["node:packages/core/package.json", "node:packages/app/package.json"]) {
      expect(byId.get(id)?.dependencies).toEqual({ status: "EVIDENCE_AVAILABLE", lockfiles: [] });
      expect(byId.get(id)?.commands).toEqual({ build: [], test: [] });
    }
  });

  it("a member whose dependencies differ from the lock is not treated as covered", () => {
    const { resolution } = resolve({ "package.json": rootPkg(), "package-lock.json": lockText({ "@w/core": "^9.9.9" }), "packages/core/package.json": corePkg, "packages/app/package.json": appPkg });
    expect(resolution.units.find((u) => u.id === "node:packages/app/package.json")?.dependencies.status).toBe("DEDE_INTEGRITY_REQUIRED");
    expect(resolution.units.find((u) => u.id === "node:packages/core/package.json")?.dependencies.status).toBe("EVIDENCE_AVAILABLE");
  });

  it("a folder the root's workspaces do not include is not covered", () => {
    const { resolution } = resolve({ "package.json": rootPkg({ workspaces: ["libs/*"] }), "package-lock.json": lockText(), "packages/app/package.json": appPkg });
    expect(resolution.units.find((u) => u.id === "node:packages/app/package.json")?.dependencies.status).toBe("DEDE_INTEGRITY_REQUIRED");
  });

  it("without a way to read the bound files nothing is claimed", () => {
    const files = { "package.json": rootPkg(), "package-lock.json": lockText(), "packages/app/package.json": appPkg };
    const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => (files as Record<string, string>)[p] ?? "" });
    const app = discovery.units.find((u) => u.manifest === "packages/app/package.json")!;
    expect(workspaceRootLock(app, discovery.units, undefined)).toBeNull();
    expect(workspaceRootLock(app, discovery.units, () => null)).toBeNull();
  });

  it("a lock that is not valid JSON is not trusted", () => {
    const { resolution } = resolve({ "package.json": rootPkg(), "package-lock.json": "{ not json", "packages/app/package.json": appPkg });
    expect(resolution.units.find((u) => u.id === "node:packages/app/package.json")?.dependencies.status).toBe("DEDE_INTEGRITY_REQUIRED");
  });

  it("the root unit itself is never a member of anything", () => {
    const { discovery, read } = resolve({ "package.json": rootPkg(), "package-lock.json": lockText(), "packages/app/package.json": appPkg });
    const root = discovery.units.find((u) => u.manifest === "package.json")!;
    expect(workspaceRootLock(root, discovery.units, read)).toBeNull();
  });
});
