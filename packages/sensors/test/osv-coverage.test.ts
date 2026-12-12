import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { OSV_DB_ECOSYSTEMS } from "@cdas/runner";
import { OSV_ADAPTER, OSV_OFFLINE_SCAN_ARGS, osvCoverage, parseOsvOutput } from "../src/supply-osv.js";
import { processTrust } from "../src/interpret.js";

// Recorded 2026-10-21: osv-scanner 1.9.0 (cdas-scanners), `scan --experimental-offline --experimental-all-packages --format json -r /work`,
// offline, against a target holding Gemfile.lock, conan/conan.lock, package-lock.json, py-pdm/pdm.lock, py-pipenv/Pipfile.lock,
// py-poetry/poetry.lock, py-uv/uv.lock and py-pylock/pylock.toml. uv.lock and pylock.toml do not appear: 1.9.0 skips them silently.
const MIXED = readFileSync(join(import.meta.dirname, "fixtures", "osv", "osv-1.9.0-all-packages-mixed.json"), "utf8");
const ALL_EXPECTED = ["/work/Gemfile.lock", "/work/conan/conan.lock", "/work/package-lock.json", "/work/py-pdm/pdm.lock",
  "/work/py-pipenv/Pipfile.lock", "/work/py-poetry/poetry.lock", "/work/py-uv/uv.lock", "/work/py-pylock/pylock.toml"];

describe("osv-scanner offline arguments", () => {
  it("never passes --offline, which osv-scanner 1.9.0 rejects (exit 127)", () => {
    const argv = OSV_ADAPTER.args({} as never, null, ["/work"]);
    expect(argv).not.toContain("--offline");
    expect(argv).toEqual(["scan", "--experimental-offline", "--experimental-all-packages", "--format", "json", "/work"]);
    expect([...OSV_OFFLINE_SCAN_ARGS]).toContain("--experimental-all-packages");
  });
});

describe("osvCoverage — missing coverage is INCONCLUSIVE, never clean", () => {
  it("recorded mixed target: skipped lockfiles and ecosystems without a supplied database are each named", () => {
    const c = osvCoverage(MIXED, ALL_EXPECTED, OSV_DB_ECOSYSTEMS);
    expect(c.status).toBe("INCONCLUSIVE");
    expect(c.reasons).toEqual([
      "/work/py-uv/uv.lock was not parsed by osv-scanner (unsupported format or unreadable); its dependencies were not checked",
      "/work/py-pylock/pylock.toml was not parsed by osv-scanner (unsupported format or unreadable); its dependencies were not checked",
      "no ConanCenter vulnerability database was supplied, so 1 ConanCenter package(s) were not checked (zlib@1.2.8)",
    ]);
    expect(c.ecosystems).toEqual({ RubyGems: 1, ConanCenter: 1, npm: 1, PyPI: 3 });
  });

  it("a package listed with zero advisories from an unsupplied ecosystem is not clean (RubyGems with no RubyGems database)", () => {
    const supplied = OSV_DB_ECOSYSTEMS.filter((e) => e !== "RubyGems");
    const c = osvCoverage(MIXED, ["/work/Gemfile.lock"], supplied);
    expect(c.status).toBe("INCONCLUSIVE");
    expect(c.reasons.join("\n")).toMatch(/no RubyGems vulnerability database was supplied, so 1 RubyGems package\(s\) were not checked \(rack@2\.0\.0\)/);
  });

  it("COMPLETE only when every expected lockfile was parsed and every package's ecosystem had a database", () => {
    const report = JSON.parse(MIXED) as { results: { source: { path: string } }[] };
    const npmOnly = JSON.stringify({ results: report.results.filter((r) => r.source.path === "/work/package-lock.json") });
    const c = osvCoverage(npmOnly, ["/work/package-lock.json"], OSV_DB_ECOSYSTEMS);
    expect(c).toEqual({ status: "COMPLETE", reasons: [], scannedSources: ["/work/package-lock.json"], ecosystems: { npm: 1 } });
    // The vulnerabilities in it are still reported.
    expect(parseOsvOutput(npmOnly).records.map((r) => r.packageName)).toEqual(["lodash"]);
  });

  it.each([
    ["empty output", ""],
    ["not JSON", "<html>error</html>"],
    ["an empty object", "{}"],
    ["null", "null"],
    ["results not an array", '{"results":{}}'],
  ])("%s is INCONCLUSIVE", (_n, out) => {
    const c = osvCoverage(out, ["/work/package-lock.json"], OSV_DB_ECOSYSTEMS);
    expect(c.status).toBe("INCONCLUSIVE");
    expect(c.reasons.length).toBeGreaterThan(0);
  });

  it("an expected lockfile missing from an otherwise valid report is INCONCLUSIVE", () => {
    const c = osvCoverage('{"results":[]}', ["/work/package-lock.json"], OSV_DB_ECOSYSTEMS);
    expect(c.status).toBe("INCONCLUSIVE");
    expect(c.reasons).toEqual(["/work/package-lock.json was not parsed by osv-scanner (unsupported format or unreadable); its dependencies were not checked"]);
  });

  it("a package with no ecosystem is INCONCLUSIVE", () => {
    const out = JSON.stringify({ results: [{ source: { path: "/work/x.lock", type: "lockfile" }, packages: [{ package: { name: "p", version: "1" } }] }] });
    expect(osvCoverage(out, ["/work/x.lock"], OSV_DB_ECOSYSTEMS).reasons).toEqual(["no (no ecosystem) vulnerability database was supplied, so 1 (no ecosystem) package(s) were not checked (p@1)"]);
  });
});

describe("generic adapter path", () => {
  it("is never admissible: the supplied databases are unknown there, even for a clean-looking report", () => {
    const exec = { outcome: "EXITED" as const, exit_code: 0, signal: null, stdout: '{"results":[]}', stderr: "", error: null, containment: null };
    expect(processTrust("osv-scanner", exec, [0, 1], 1000)).toEqual([]);
    const i = OSV_ADAPTER.interpret(exec, { timeoutMs: 1000 } as never);
    expect(i.trust).toHaveLength(1);
    expect(i.trust[0]).toMatch(/^osv-scanner coverage INCONCLUSIVE/);
  });
});
