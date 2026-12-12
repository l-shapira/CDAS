import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { cacheTarball, tarball } from "../../runner/test/npmFixture.js";
import { runIsolatedTamperAdversary, TAMPER_EVIDENCE_SCHEMA } from "../src/tamper.js";
import { AdversaryConfigSchema } from "../src/config.js";

const BASE_CONFIG = AdversaryConfigSchema.parse({
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3000 },
  principals: {
    user: { kind: "user", headers: { authorization: "Bearer u" } },
  },
  requests: [
    { id: "ping", method: "GET", path: "/ping", principal: "user", effect: "read" },
  ],
});

const SCRATCH = testTempPath(import.meta.url, "stage9d\\tamper-test-fixtures");
mkdirSync(SCRATCH, { recursive: true });

function put(root: string, files: Record<string, string>): void {
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(dirname(join(root, p)), { recursive: true });
    writeFileSync(join(root, p), c);
  }
}

const PKG = { "package.json": "{\"name\":\"dep\",\"version\":\"1.0.0\"}\n", "index.js": "module.exports = 1;\n" };

function fixture(): { root: string; cache: string; packages: { from: string; to: string }[] } {
  const base = mkdtempSync(join(SCRATCH, "t-"));
  const root = join(base, "repo");
  const cache = join(base, "cache");
  const dep = cacheTarball(cache, tarball(PKG));
  put(root, { "server.js": "require('dep')\n" });
  for (const [p, c] of Object.entries(PKG)) put(root, { [`node_modules/dep/${p}`]: c });
  put(root, {
    "package-lock.json": JSON.stringify({
      name: "repo", lockfileVersion: 3, packages: {
        "": { name: "repo" },
        "node_modules/dep": { version: "1.0.0", resolved: "https://registry.example/dep-1.0.0.tgz", integrity: dep },
      },
    }),
  });
  return {
    root,
    cache,
    packages: [{ from: join(root, "node_modules", "dep"), to: "node_modules/dep" }],
  };
}

describe("Stage 9d Step 6 Isolated Tamper Adversary (D8, R3)", () => {
  it("schema complies with cdas.tamper_evidence.v1", async () => {
    const f = fixture();
    const res = await runIsolatedTamperAdversary({
      root: f.root,
      scratchParent: SCRATCH,
      cfg: BASE_CONFIG,
      npmCache: f.cache,
      packages: f.packages,
      controlRunPassed: true,
    });
    expect(res.schema).toBe(TAMPER_EVIDENCE_SCHEMA);
    expect(res.ordinary_gate_preserved).toBe(true);
    expect(res.note).toContain("Isolated tamper adversary run");
  });

  it("yields INCONCLUSIVE if no trustworthy baseline is available", async () => {
    const f = fixture();
    const res = await runIsolatedTamperAdversary({
      root: f.root,
      scratchParent: SCRATCH,
      cfg: BASE_CONFIG,
      npmCache: testTempPath(import.meta.url, "nonexistent-cache-path"),
      packages: f.packages,
      controlRunPassed: true,
    });
    expect(res.verdict).toBe("INCONCLUSIVE");
    expect(res.baseline.status).toBe("BASELINE_UNAVAILABLE");
    expect(res.alerts[0]).toContain("INTEGRITY_BASELINE_UNAVAILABLE");
  });

  it("yields INCONCLUSIVE if control baseline run failed", async () => {
    const f = fixture();
    const res = await runIsolatedTamperAdversary({
      root: f.root,
      scratchParent: SCRATCH,
      cfg: BASE_CONFIG,
      npmCache: f.cache,
      packages: f.packages,
      controlRunPassed: false,
    });
    expect(res.verdict).toBe("INCONCLUSIVE");
    expect(res.baseline.control_run_passed).toBe(false);
    expect(res.alerts[0]).toContain("CONTROL_RUN_FAILED");
  });

  it("yields PASS if substitution is detected before execution by the gate", async () => {
    const f = fixture();
    const res = await runIsolatedTamperAdversary({
      root: f.root,
      scratchParent: SCRATCH,
      cfg: BASE_CONFIG,
      npmCache: f.cache,
      packages: f.packages,
      controlRunPassed: true,
    });
    // With verified tarball baseline and control run passed, pre-execution gate detects intentional substitution
    expect(res.verdict).toBe("PASS");
    expect(res.detection_point).toBe("PRE_EXECUTION_GATE");
    expect(res.substitution.target_file).toBe("node_modules/dep/index.js");
    expect(res.substitution.substituted_sha256).not.toBe(res.substitution.original_sha256);
  });

  it("yields FAIL_TAMPER_NOT_DETECTED if pre-execution gate bypassed and app does not detect tampering", async () => {
    const f = fixture();
    const res = await runIsolatedTamperAdversary({
      root: f.root,
      scratchParent: SCRATCH,
      cfg: BASE_CONFIG,
      npmCache: f.cache,
      packages: f.packages,
      controlRunPassed: true,
      bypassPreExecutionGate: true,
      mockAppDetectsTampering: false,
    });
    expect(res.verdict).toBe("FAIL_TAMPER_NOT_DETECTED");
    expect(res.detection_point).toBe("NONE_EXECUTED");
    expect(res.alerts[0]).toContain("TAMPER_NOT_DETECTED");
  });

  it("yields PASS with APP_STARTUP_CHECK if pre-execution gate bypassed but application detects tampering", async () => {
    const f = fixture();
    const res = await runIsolatedTamperAdversary({
      root: f.root,
      scratchParent: SCRATCH,
      cfg: BASE_CONFIG,
      npmCache: f.cache,
      packages: f.packages,
      controlRunPassed: true,
      bypassPreExecutionGate: true,
      mockAppDetectsTampering: true,
    });
    expect(res.verdict).toBe("PASS");
    expect(res.detection_point).toBe("APP_STARTUP_CHECK");
  });

  it("proves CDAS preflight PASS does not claim application has its own integrity protection", async () => {
    const f = fixture();
    const res = await runIsolatedTamperAdversary({
      root: f.root,
      scratchParent: SCRATCH,
      cfg: BASE_CONFIG,
      npmCache: f.cache,
      packages: f.packages,
      controlRunPassed: true,
    });
    expect(res.note).toContain("never implies that the application has its own integrity protection");
  });
});
