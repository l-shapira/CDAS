import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { cacheTarball, tarball } from "../../runner/test/npmFixture.js";
import { write } from "../../store/test/helpers.js";
import { appFiles, FAMILIES_8C, tempDir } from "./fixture.js";
import { runAdversary, type AdversaryResult } from "../src/index.js";

/**
 * Stage 9d (D9, R1, R3): the pre-execution dependency integrity gate on the adversary path. A missing, corrupt or mismatched baseline
 * blocks execution: overall NOT_PERFORMED, every case NOT_PERFORMED with the gate reason, the integrity record and its alerts kept.
 * No Docker is needed: the gate decides before any container is probed or created. The CLI points at a binary that does not exist,
 * so a run that got past the gate would report a sandbox failure, never the gate reason.
 */

const SCRATCH = testTempPath(import.meta.url, "stage9d/adversary-gate-tests");
mkdirSync(SCRATCH, { recursive: true });
const NO_DOCKER = { bin: testTempPath(import.meta.url, "stage9d/no-such-docker.exe"), env: {} };

const DEP = { "package.json": "{\"name\":\"dep\",\"version\":\"1.0.0\"}\n", "index.js": "module.exports = 1;\n" };

/** The 8c ledger app plus node_modules/dep, a lockfile naming dep's tarball, and a private npm cache holding it. */
function app(): { root: string; cache: string; sri: string } {
  const root = tempDir("adv-gate");
  const cache = join(tempDir("adv-gate-cache"), "npm");
  const sri = cacheTarball(cache, tarball(DEP));
  write(root, {
    ...appFiles(false),
    "package-lock.json": JSON.stringify({ name: "ledger-fixture", lockfileVersion: 3, packages: { "": { name: "ledger-fixture" }, "node_modules/dep": { version: "1.0.0", resolved: "https://registry.example/dep-1.0.0.tgz", integrity: sri } } }),
  });
  for (const [p, c] of Object.entries(DEP)) { const f = join(root, "node_modules", "dep", p); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, c); }
  return { root, cache, sri };
}

const run = (root: string, npmCache: string): Promise<AdversaryResult> =>
  runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, npmCache, cli: NO_DOCKER });

function blocked(r: AdversaryResult, code: "DEPENDENCY_MISMATCH" | "INTEGRITY_BASELINE_UNAVAILABLE", status: string, alert: string): void {
  expect(r.status).toBe("NOT_PERFORMED");
  expect(r.containment).toBe("NOT_EXECUTED");
  expect(r.sandbox).toBeNull();
  expect(r.reasons.some((x) => x.startsWith(`${code}: dependency integrity is ${status}; nothing was executed`))).toBe(true);
  expect(r.reasons.some((x) => x.startsWith(alert))).toBe(true);
  expect(r.dependency_integrity?.status).toBe(status);
  expect(r.dependency_integrity).not.toHaveProperty("snapshot_fallback");
  expect(r.cases.length).toBeGreaterThan(0);
  expect(r.cases.every((c) => c.verdict === "NOT_PERFORMED" && c.reasons[0]!.startsWith(code))).toBe(true);
  expect(r.summary.by_verdict.NOT_PERFORMED).toBe(r.cases.length);
}

describe("adversary runs are refused by the dependency integrity gate", () => {
  it("BASELINE_UNAVAILABLE: no npm cache at the given location", async () => {
    const a = app();
    blocked(await run(a.root, join(a.cache, "absent")), "INTEGRITY_BASELINE_UNAVAILABLE", "BASELINE_UNAVAILABLE", "NPM_CACHE_UNAVAILABLE");
  }, 60_000);

  it("BASELINE_UNAVAILABLE: the tarball is absent from the cache (CDAS never downloads)", async () => {
    const a = app();
    rmSync(join(a.cache, "_cacache"), { recursive: true });
    mkdirSync(join(a.cache, "_cacache"));
    blocked(await run(a.root, a.cache), "INTEGRITY_BASELINE_UNAVAILABLE", "BASELINE_UNAVAILABLE", "INTEGRITY_BASELINE_UNAVAILABLE");
  }, 60_000);

  it("a cache entry is not a baseline by being present: bytes that do not hash to the lockfile integrity are CACHE_TARBALL_CORRUPT", async () => {
    const a = app();
    const hex = Buffer.from(a.sri.slice(7), "base64").toString("hex");
    // A well-formed tarball with different content, stored under the lockfile's digest path (a poisoned or substituted cache entry).
    writeFileSync(join(a.cache, "_cacache", "content-v2", "sha512", hex.slice(0, 2), hex.slice(2, 4), hex.slice(4)), tarball({ ...DEP, "index.js": "module.exports = 'evil';\n" }));
    blocked(await run(a.root, a.cache), "INTEGRITY_BASELINE_UNAVAILABLE", "BASELINE_UNAVAILABLE", "CACHE_TARBALL_CORRUPT");
  }, 60_000);

  it("MISMATCH: an installed file differs from its verified tarball", async () => {
    const a = app();
    writeFileSync(join(a.root, "node_modules", "dep", "index.js"), "module.exports = 'tampered';\n");
    const r = await run(a.root, a.cache);
    blocked(r, "DEPENDENCY_MISMATCH", "MISMATCH", "DEPENDENCY_MISMATCH");
    expect(r.dependency_integrity!.packages[0]!.mismatches).toEqual([expect.objectContaining({ path: "node_modules/dep/index.js", kind: "modified" })]);
  }, 60_000);

  it("BASELINE_UNAVAILABLE: no lockfile names the installed package", async () => {
    const a = app();
    rmSync(join(a.root, "package-lock.json"));
    blocked(await run(a.root, a.cache), "INTEGRITY_BASELINE_UNAVAILABLE", "BASELINE_UNAVAILABLE", "INTEGRITY_BASELINE_UNAVAILABLE");
  }, 60_000);

  it("control: with a verifying baseline the gate passes and the run proceeds to the sandbox (which this CLI cannot reach)", async () => {
    const a = app();
    const r = await run(a.root, a.cache);
    expect(r.dependency_integrity?.status).toBe("VERIFIED");
    expect(r.reasons.some((x) => /DEPENDENCY_MISMATCH|INTEGRITY_BASELINE_UNAVAILABLE/.test(x))).toBe(false);
  }, 120_000);
});
