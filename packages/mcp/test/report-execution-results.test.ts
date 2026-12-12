import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { digestBytes } from "@cdas/dede";
import { afterEach, describe, expect, it } from "vitest";
import { buildReport } from "../src/report-builder.js";

const oldCacheRoot = process.env.CDAS_CACHE_ROOT;
afterEach(() => {
  if (oldCacheRoot === undefined) delete process.env.CDAS_CACHE_ROOT;
  else process.env.CDAS_CACHE_ROOT = oldCacheRoot;
});

describe("report builder exports verified CDAS test interpretations", () => {
  it("includes existing verdicts from a valid manifest whose digest matches", () => {
    const temp = mkdtempSync(join(tmpdir(), "cdas-report-run-manifest-"));
    process.env.CDAS_CACHE_ROOT = temp;
    try {
      const base = join(temp, "dede", "review", "run");
      mkdirSync(base, { recursive: true });
      const file = join(base, "run-manifest.json");
      const bytes = Buffer.from(JSON.stringify({
        schema: "cdas.dede_run_manifest.v1",
        actions: [{ group: "node", id: "tests", purpose: "test", hostResults: { status: "available", value: { authority: "CDAS", verdict: "passing-tests", complete: true, passed: 2, failed: 0 } } }],
      }));
      writeFileSync(file, bytes);
      const report = makeReport(file, digestBytes(bytes));
      expect(report).toContain('CDAS interpreted test results: {"status":"AVAILABLE","execution_complete":true,"results":[{"action":"node:tests","purpose":"test","hostResults":{"status":"available","value":{"authority":"CDAS","verdict":"passing-tests","passed":2,"failed":0,"complete":true}}}]}');
    } finally { rmSync(temp, { recursive: true, force: true }); }
  });

  it("marks a missing manifest and a digest mismatch without changing recorded execution status", () => {
    const temp = mkdtempSync(join(tmpdir(), "cdas-report-missing-manifest-"));
    process.env.CDAS_CACHE_ROOT = temp;
    try {
      const missingDir = join(temp, "dede", "review", "missing");
      mkdirSync(missingDir, { recursive: true });
      const missing = join(missingDir, "run-manifest.json");
      expect(makeReport(missing, "sha256:" + "0".repeat(64))).toContain('CDAS interpreted test results: {"status":"MISSING_MANIFEST","execution_complete":true}');
      const base = join(temp, "dede", "review", "run");
      mkdirSync(base, { recursive: true });
      const file = join(base, "run-manifest.json");
      writeFileSync(file, JSON.stringify({ schema: "cdas.dede_run_manifest.v1", actions: [] }));
      expect(makeReport(file, "sha256:" + "0".repeat(64))).toContain('CDAS interpreted test results: {"status":"DIGEST_MISMATCH","execution_complete":true}');
    } finally { rmSync(temp, { recursive: true, force: true }); }
  });

  it("preserves an action with no interpreted verdict as absent instead of inferring from its exit code", () => {
    const temp = mkdtempSync(join(tmpdir(), "cdas-report-no-verdict-"));
    process.env.CDAS_CACHE_ROOT = temp;
    try {
      const base = join(temp, "dede", "review", "run");
      mkdirSync(base, { recursive: true });
      const file = join(base, "run-manifest.json");
      const bytes = Buffer.from(JSON.stringify({ schema: "cdas.dede_run_manifest.v1", actions: [{ group: "node", id: "tests", purpose: "test", hostResults: { status: "absent", reason: "No verdict" } }] }));
      writeFileSync(file, bytes);
      expect(makeReport(file, digestBytes(bytes))).toContain('"hostResults":{"status":"absent","reason":"No verdict"}');
    } finally { rmSync(temp, { recursive: true, force: true }); }
  });
});

function makeReport(manifestPath: string, digest: string): string {
  const result = {
    status: "EXECUTED",
    commands: [{ purpose: "test", command: "test command", outcome: "EXITED", exit_code: 137, stdout: "", stderr: "", reasons: [] }],
    run_manifest: { path: manifestPath, digest, complete: true, executionComplete: true },
  };
  return buildReport("fixture", "E:/fixture", [{ tool: "cdas_test", args: { root: "E:/fixture" }, isError: false, ms: 1, text: JSON.stringify(result), run_id: "R1", build_id: "B1" }], "2026-01-01T00:00:00.000Z", [], { runId: "R1", buildId: "B1" });
}
