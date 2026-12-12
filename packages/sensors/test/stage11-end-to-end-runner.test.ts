import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { systemClock } from "@cdas/core";
import { DEFAULT_SANDBOX, CDAS_UNIFIED_SCANNER_IMAGE, OFFICIAL_SCANNER_MANIFESTS, probeSandbox, type SandboxResult, type SandboxRunSpec } from "@cdas/runner";
import {
  COMPLETED_EXIT,
  realStage11Deps,
  runStage11Review,
  stage11ScanArgv,
  type Stage11Review,
  type Stage11Tool,
} from "../src/stage11-review.js";
import { approvedCatalog } from "./stage11-harness.js";

/**
 * Real pinned image, real Docker. Nothing here constructs an execution record or a scanner result: the production entry point
 * (runStage11Review) probes containment, verifies binary identity, prepares databases (offline, from the existing cache), runs the
 * production argv and validates output. The test only observes the raw sandbox results (a pass-through wrapper) and checks that every
 * recorded success is backed by them. Whatever the cache state, the assertions hold; nothing claims the image or databases are approved.
 */
const SCRATCH = testTempPath(import.meta.url, "runner-e2e-tests");
const CACHE = testTempPath(import.meta.url, "scanner-db-live");
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(CACHE, { recursive: true });

const probe = await probeSandbox({ ...DEFAULT_SANDBOX, image: CDAS_UNIFIED_SCANNER_IMAGE });
const dockerIt = it.skipIf(!probe.available);
const SECRET = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

function target(): { root: string; files: { path: string; sha256: string }[] } {
  const root = mkdtempSync(join(SCRATCH, "target-"));
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "controlled-target", version: "1.0.0", dependencies: { lodash: "4.17.20" } }, null, 2),
    "package-lock.json": JSON.stringify({ name: "controlled-target", version: "1.0.0", lockfileVersion: 3, requires: true,
      packages: { "": { name: "controlled-target", version: "1.0.0", dependencies: { lodash: "4.17.20" } },
        "node_modules/lodash": { version: "4.17.20", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz" } } }, null, 2),
    "secrets.env": `GITHUB_PAT=${SECRET}\n`,
    // Malicious repository config: allowlists every path and has no rules. gitleaks must ignore it (CDAS-pinned --config).
    ".gitleaks.toml": ["title = \"suppress everything\"", "[allowlist]", "paths = ['''.*''']", "regexes = ['''.*''']"].join("\n") + "\n",
    ".github/workflows/ci.yml": ["name: CI", "on: [push]", "jobs:", "  build:", "    runs-on: ubuntu-latest", "    steps:",
      "      - uses: actions/checkout@v3", "      - run: echo 'build'"].join("\n"),
    "CMakeLists.txt": ["cmake_minimum_required(VERSION 3.20)", "project(ControlledNative)", "add_executable(main src/main.c)"].join("\n"),
    "src/main.c": "int main() { return 0; }\n",
  };
  const out: { path: string; sha256: string }[] = [];
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(join(root, p, ".."), { recursive: true });
    writeFileSync(join(root, p), c);
    out.push({ path: p, sha256: sha(c) });
  }
  return { root, files: out };
}

async function realReview(manifests: Parameters<typeof runStage11Review>[0]["manifests"]): Promise<{ r: Stage11Review; raw: { spec: SandboxRunSpec; res: SandboxResult }[] }> {
  const { root, files } = target();
  const raw: { spec: SandboxRunSpec; res: SandboxResult }[] = [];
  const r = await runStage11Review({
    root, files, sourceDigest: "e".repeat(64), currentSourceDigest: () => "e".repeat(64), scratchParent: join(SCRATCH, "stage11"), cacheRoot: CACHE,
    clock: systemClock, offline: true, manifests,
    deps: { runInSandbox: async (spec) => { const res = await realStage11Deps.runInSandbox(spec); raw.push({ spec, res }); return res; } },
  });
  return { r, raw };
}

const gate = (r: Stage11Review, g: string) => r.evaluation.gateResults.find((x) => x.gate === g)!;

/** Every recorded success must be backed by a raw sandbox result of the production scan argv, an accepted exit code and that output. */
function assertNoManufacturedSuccess(r: Stage11Review, raw: { spec: SandboxRunSpec; res: SandboxResult }[]): void {
  for (const run of r.runs) {
    const rec = run.record;
    const scans = raw.filter((x) => JSON.stringify(x.spec.argv) === JSON.stringify(stage11ScanArgv(run.tool as Stage11Tool)));
    expect(scans.length, `${run.tool}: production argv run at most once`).toBeLessThanOrEqual(1);
    if (run.outcome === "PASS" || run.outcome === "FINDINGS") {
      expect(scans, `${run.tool}: a success needs a real scan`).toHaveLength(1);
      const res = scans[0]!.res;
      expect(res.outcome).toBe("EXITED");
      expect(COMPLETED_EXIT[run.tool as Stage11Tool]).toContain(res.exit_code);
      expect(run.exitCode).toBe(res.exit_code);
      expect(run.outputSha256).toBe(sha(res.stdout));
      expect(rec?.execution.outputValidated).toBe(true);
      expect(rec?.execution.exitCode).toBe(res.exit_code);
      expect(rec?.execution.outputSha256).toBe(sha(res.stdout));
    } else if (rec !== null) {
      // Only a partial run whose whole output was validated (osv-scanner, incomplete ecosystem coverage) keeps validated output.
      expect(rec.execution.outputValidated, `${run.tool}: ${run.outcome} is not validated output`).toBe(run.ecosystemCoverage !== undefined);
      expect(rec.outcome).not.toBe("PASS");
    }
  }
  // Only production scan argv (and the identity script) ever ran; a version probe is never a scan.
  for (const x of raw) {
    const isScan = (Object.keys(COMPLETED_EXIT) as Stage11Tool[]).some((t) => JSON.stringify(x.spec.argv) === JSON.stringify(stage11ScanArgv(t)));
    expect(isScan || x.spec.argv[0] === "/bin/sh", `unexpected run ${x.spec.argv.join(" ")}`).toBe(true);
    expect(x.spec.argv).not.toContain("--version");
  }
}

describe("Stage 11 end-to-end: runStage11Review against the real (UNVERIFIED) scanner image", () => {
  dockerIt("shipped catalog: only approved scanners run; native config keeps Gate D NOT_PERFORMED; every unrun analysis is limited, never clean", async () => {
    const { r, raw } = await realReview(OFFICIAL_SCANNER_MANIFESTS);
    assertNoManufacturedSuccess(r, raw);
    for (const run of r.runs)
      if (OFFICIAL_SCANNER_MANIFESTS[run.tool]?.imageDigestStatus !== "VERIFIED") expect(run.outcome).toBe("NOT_PERFORMED");
    expect(gate(r, "GateD_NativeCoverage")).toMatchObject({ status: "NOT_PERFORMED", isReady: true, blockers: [] });
    expect(gate(r, "GateD_NativeCoverage").gaps[0]).toMatch(/CMakeLists\.txt/);
    // Unrun analyses limit the review; only an integrity failure (e.g. a compromised toolchain) makes it NOT_READY.
    expect(gate(r, "GateB_Secrets").status).not.toBe("PASS");
    if (r.evaluation.isReady) expect(r.evaluation.summary).toMatch(/Limited analyses: .*GateD_NativeCoverage NOT_PERFORMED/);
    expect(JSON.stringify(r)).not.toContain(SECRET);
  }, 300_000);

  dockerIt("every scanner approved for the test: real identity, real scans, every success traceable to its raw result", async () => {
    const { r, raw } = await realReview(approvedCatalog());
    assertNoManufacturedSuccess(r, raw);
    const byTool = (t: string) => r.runs.find((x) => x.tool === t)!;
    // gitleaks needs no database: when the binary identity holds it must have scanned and found the planted token (redacted),
    // despite the repository's suppress-everything .gitleaks.toml (overridden by the pinned config, recorded as an observation).
    const gl = r.identity?.checks.find((c) => c.toolId === OFFICIAL_SCANNER_MANIFESTS.gitleaks!.toolId);
    if (gl?.ok === true) {
      expect(byTool("gitleaks").outcome).toBe("FINDINGS");
      expect(byTool("gitleaks").ruleset?.name).toBe("gitleaks-default@v8.21.2");
      expect(gate(r, "GateB_Secrets").status).toBe("FAIL");
      expect(gate(r, "GateB_Secrets").limitations.some((l) => /^CANDIDATE_SECRET finding in secrets\.env:1/.test(l))).toBe(true);
    } else expect(byTool("gitleaks").outcome).toBe("NOT_PERFORMED");
    expect(r.discovery.overriddenScannerConfig.map((c) => c.file)).toEqual([".gitleaks.toml"]);
    // Vulnerability scanners: a database that is not CURRENT means no scan and Gate C not PASS.
    for (const t of ["trivy", "osv_scanner", "dependency_check"]) {
      const run = byTool(t);
      if (run.reasonCode === "DATABASE_STALE" || run.reasonCode === "DATABASE_UNAVAILABLE") expect(raw.some((x) => JSON.stringify(x.spec.argv) === JSON.stringify(stage11ScanArgv(t as Stage11Tool)))).toBe(false);
      if (run.outcome !== "PASS" && run.outcome !== "FINDINGS") expect(gate(r, "GateC_Vulnerabilities").status).not.toBe("PASS");
    }
    expect(gate(r, "GateD_NativeCoverage")).toMatchObject({ status: "NOT_PERFORMED", isReady: true });
    if (r.evaluation.isReady) expect(r.evaluation.summary).toMatch(/Limited analyses: .*GateD_NativeCoverage NOT_PERFORMED/);
    expect(JSON.stringify(r)).not.toContain(SECRET);
  }, 600_000);
});
