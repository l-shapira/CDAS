import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { sha256Hex } from "@cdas/core";
import { cacheTarball, tarball } from "./npmFixture.js";
import { createWorkspace, untarFiles, verifyDependencyIntegrity, WorkspaceError, type IntegrityResult } from "../src/index.js";

/** Stage 9d pre-execution dependency integrity gate (D8, D9, R1, R3): offline npm-cache tarball re-verify, fail closed. */

const SCRATCH = testTempPath(import.meta.url, "stage9d\\integrity-tests");
mkdirSync(SCRATCH, { recursive: true });

function put(root: string, files: Record<string, string>): void {
  for (const [p, c] of Object.entries(files)) { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), c); }
}

const PKG = { "package.json": "{\"name\":\"dep\",\"version\":\"1.0.0\"}\n", "index.js": "module.exports = 1;\n", "lib/x.js": "x\n" };
const NESTED = { "package.json": "{\"name\":\"inner\",\"version\":\"2.0.0\"}\n", "i.js": "i\n" };

/** A reviewed tree with node_modules/dep (and dep's nested inner), a lockfile and a private npm cache holding both tarballs. */
function fixture(): { root: string; cache: string } {
  const base = mkdtempSync(join(SCRATCH, "t-"));
  const root = join(base, "repo");
  const cache = join(base, "cache");
  const dep = cacheTarball(cache, tarball(PKG));
  const inner = cacheTarball(cache, tarball(NESTED));
  put(root, { "server.js": "require('dep')\n" });
  for (const [p, c] of Object.entries(PKG)) put(root, { [`node_modules/dep/${p}`]: c });
  for (const [p, c] of Object.entries(NESTED)) put(root, { [`node_modules/dep/node_modules/inner/${p}`]: c });
  put(root, {
    "package-lock.json": JSON.stringify({
      name: "repo", lockfileVersion: 3, packages: {
        "": { name: "repo" },
        "node_modules/dep": { version: "1.0.0", resolved: "https://registry.example/dep-1.0.0.tgz", integrity: dep },
        "node_modules/dep/node_modules/inner": { version: "2.0.0", resolved: "https://registry.example/inner-2.0.0.tgz", integrity: inner },
      },
    }),
  });
  return { root, cache };
}
const verify = (f: { root: string; cache: string }): IntegrityResult =>
  verifyDependencyIntegrity({ root: f.root, packages: [{ from: join(f.root, "node_modules", "dep"), to: "node_modules/dep" }], npmCache: f.cache });

describe("dependency integrity gate", () => {
  it("reads npm-style tarballs: regular files only, first path segment stripped, escapes refused", () => {
    const files = untarFiles(gunzipSync(tarball({ "a.js": "a", "d/b.js": "bb" })));
    expect(files instanceof Map && [...files.keys()]).toEqual(["a.js", "d/b.js"]);
    expect(untarFiles(gunzipSync(tarball({ "../../evil": "x" }, "package")))).toMatch(/escapes its package/);
  });

  it("VERIFIED: every installed file (nested packages too) equals its lockfile-named cached tarball entry", () => {
    const r = verify(fixture());
    expect(r.record.status).toBe("VERIFIED");
    expect(r.record.baseline).toBe("NPM_CACHE_TARBALL");
    expect(r.record.packages.map((p) => [p.to, p.status, p.files_verified])).toEqual([
      ["node_modules/dep", "VERIFIED", 3], ["node_modules/dep/node_modules/inner", "VERIFIED", 2],
    ]);
    expect(r.files.get("node_modules/dep/index.js")).toBe(sha256Hex(PKG["index.js"]));
    expect(r.record.note).toMatch(/never implies the application has its own integrity protection/);
  });

  it("MISMATCH: a modified, an extra and a missing file are each reported; nothing is verified for that package", () => {
    const f = fixture();
    writeFileSync(join(f.root, "node_modules", "dep", "index.js"), "module.exports = 'tampered';\n");
    writeFileSync(join(f.root, "node_modules", "dep", "postinstall-output.js"), "built\n");
    rmSync(join(f.root, "node_modules", "dep", "lib", "x.js"));
    const r = verify(f);
    expect(r.record.status).toBe("MISMATCH");
    const dep = r.record.packages.find((p) => p.to === "node_modules/dep")!;
    expect(dep.mismatches.map((m) => [m.path, m.kind])).toEqual([
      ["node_modules/dep/index.js", "modified"], ["node_modules/dep/lib/x.js", "missing"], ["node_modules/dep/postinstall-output.js", "extra"],
    ]);
    expect(r.files.has("node_modules/dep/package.json")).toBe(false);
    expect(r.record.alerts.some((a) => a.startsWith("DEPENDENCY_MISMATCH"))).toBe(true);
  });

  it("BASELINE_UNAVAILABLE: tarball absent from the cache, no lockfile, no cache, a corrupt cache entry", () => {
    const a = fixture();
    rmSync(join(a.cache, "_cacache"), { recursive: true });
    expect(verify(a).record.packages[0]!.reason).toMatch(/not in the local npm cache; CDAS never downloads/);
    expect(verify(a).record.status).toBe("BASELINE_UNAVAILABLE");
    expect(verify(a).record.alerts.some((x) => x.startsWith("INTEGRITY_BASELINE_UNAVAILABLE"))).toBe(true);

    const b = fixture();
    rmSync(join(b.root, "package-lock.json"));
    expect(verify(b).record.packages[0]!.reason).toMatch(/no package-lock\.json/);

    const c = fixture();
    expect(verifyDependencyIntegrity({ root: c.root, packages: [{ from: join(c.root, "node_modules", "dep"), to: "node_modules/dep" }], npmCache: join(c.cache, "nope") }).record.alerts
      .some((x) => x.startsWith("NPM_CACHE_UNAVAILABLE"))).toBe(true);

    const d = fixture();
    const r0 = verify(d);
    const hex = Buffer.from(r0.record.packages[0]!.integrity!.slice(7), "base64").toString("hex");
    writeFileSync(join(d.cache, "_cacache", "content-v2", "sha512", hex.slice(0, 2), hex.slice(2, 4), hex.slice(4)), "garbage");
    const r = verify(d);
    expect(r.record.status).toBe("BASELINE_UNAVAILABLE");
    expect(r.record.alerts.some((x) => x.startsWith("CACHE_TARBALL_CORRUPT"))).toBe(true);
  });

  it("the lockfile names the workspace position: content living outside the tree (junction/shared install) is still verified byte for byte", () => {
    const e = fixture();
    const outside = mkdtempSync(join(SCRATCH, "outside-"));
    put(outside, PKG);
    const ro = verifyDependencyIntegrity({ root: e.root, packages: [{ from: outside, to: "node_modules/dep" }], npmCache: e.cache });
    expect(ro.record.packages).toMatchObject([{ to: "node_modules/dep", lock_key: "node_modules/dep", source_outside_tree: true, status: "VERIFIED" }]);
    writeFileSync(join(outside, "index.js"), "module.exports = 'shared install tampered';\n");
    expect(verifyDependencyIntegrity({ root: e.root, packages: [{ from: outside, to: "node_modules/dep" }], npmCache: e.cache }).record.status).toBe("MISMATCH");
    expect(verifyDependencyIntegrity({ root: e.root, packages: [{ from: outside, to: "vendor/dep" }], npmCache: e.cache }).record.packages[0]!.reason).toMatch(/not a node_modules path/);
  });

  it("VERIFIED_EMPTY when nothing from node_modules is copied", () => {
    const f = fixture();
    expect(verifyDependencyIntegrity({ root: f.root, packages: [], npmCache: f.cache }).record).toMatchObject({ status: "VERIFIED_EMPTY", npm_cache: null });
  });
});

describe("createWorkspace enforces the gate (no route around it)", () => {
  const ws = (f: { root: string }, integrity: IntegrityResult | undefined) => createWorkspace({
    root: f.root, files: [{ path: "server.js", sha256: sha256Hex("require('dep')\n") }], externalDirs: [{ from: join(f.root, "node_modules", "dep"), to: "node_modules/dep" }],
    parent: SCRATCH, name: `ws-${process.hrtime.bigint().toString(36)}`, ...(integrity ? { dependencyIntegrity: integrity } : {}),
  });
  const code = (f: () => unknown): string => { try { f(); } catch (e) { return e instanceof WorkspaceError ? e.code : String(e); } return "NO_ERROR"; };

  it("copies dependency files only under a VERIFIED record, and refuses without one, with a failing one, or after a post-verification change", () => {
    const f = fixture();
    const good = verify(f);
    const w = ws(f, good);
    expect(w.file_count).toBe(6);
    w.destroy();
    expect(code(() => ws(f, undefined))).toBe("INTEGRITY");
    writeFileSync(join(f.root, "node_modules", "dep", "index.js"), "module.exports = 'swapped after verify';\n");
    expect(code(() => ws(f, good))).toBe("INTEGRITY");
    expect(code(() => ws(f, verify(f)))).toBe("INTEGRITY");
  });

  it("bound files under node_modules are dependency code too", () => {
    const f = fixture();
    const spec = { root: f.root, files: [{ path: "node_modules/dep/index.js", sha256: sha256Hex(PKG["index.js"]) }], parent: SCRATCH, name: `ws-b-${process.hrtime.bigint().toString(36)}` };
    expect(code(() => createWorkspace(spec))).toBe("INTEGRITY");
    const w = createWorkspace({ ...spec, name: `${spec.name}-ok`, dependencyIntegrity: verify(f) });
    w.destroy();
  });
});

