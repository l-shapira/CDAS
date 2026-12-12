import { describe, expect, it } from "vitest";
import type { Command } from "@cdas/dede";
import { dedeHostResults } from "../src/dede-results.js";

const command: Command = { id: "test", purpose: "test", cwd: ".", prerequisites: [], evidence: [], kind: "exec", executable: "node", argv: ["--test"], parser: { status: "available", value: { id: "node-tap", version: "1", format: "tap", configuration: { reporter: "tap" } } } };
const tap = (total: number, passed: number, failed: number, skipped = 0, cancelled = 0, todo = 0) => `TAP version 13\nok 1 - first\nnot ok 2 - later # TODO\n# tests ${total}\n# pass ${passed}\n# fail ${failed}\n# skipped ${skipped}\n# cancelled ${cancelled}\n# todo ${todo}\n`;
const result = (stdout: string, exit_code = 0, outcome = "EXITED" as const) => dedeHostResults(command, { stdout, exit_code, outcome });

describe("CDAS attribution of application results", () => {
  it("attributes harness checks separately from CTest assertions and rejects missing summaries", () => {
    for (const [id, stdout, verdict, passed] of [
      ["cdas-python-harness", "[cdas-test-harness] Summary: 2 passed, 0 failed, 1 skipped/xfail.\n", "passing-checks", 2],
      ["cdas-node-harness", "[cdas-test-harness] Completed 3 verification check(s) successfully.\n", "passing-checks", 3],
      ["ctest-console", "100% tests passed, 0 tests failed out of 1\n", "passing-tests", 1],
    ] as const) {
      const scoped = { ...command, parser: { status: "available" as const, value: { id, version: "1", format: "text" } } };
      expect(dedeHostResults(scoped, { outcome: "EXITED", exit_code: 0, stdout })).toMatchObject({ value: { verdict, passed } });
      expect(dedeHostResults(scoped, { outcome: "EXITED", exit_code: 0, stdout: "no tests" })).toMatchObject({ value: { verdict: "parser-failure" } });
    }
  });
  it("attributes completed Python test functions separately from successful module imports", () => {
    const python = { ...command, parser: { status: "available" as const, value: { id: "cdas-python-harness", version: "1", format: "text" } } };
    const stdout = "[cdas-test-harness] Imported and verified module: api.service\n[cdas-test-harness] PASS api/test_value.py::test_locked\n[cdas-test-harness] Summary: 2 passed, 1 failed, 0 skipped/xfail.\n";
    const stderr = "[cdas-test-harness] FAIL api/test_value.py::test_value: unexpected value\n";
    expect(dedeHostResults(python, { stdout, stderr, outcome: "EXITED", exit_code: 1 })).toMatchObject({ value: {
      executed: 3, individual: [{ name: "api/test_value.py::test_locked", outcome: "passed" }, { name: "api/test_value.py::test_value", outcome: "failed" }],
    } });
  });
  it("attributes VSTest console summaries and refuses missing or inconsistent counts", () => {
    const dotnet = { ...command, executable: "dotnet", parser: { status: "available" as const, value: { id: "vstest-console", version: "1", format: "text" } } };
    const run = { outcome: "EXITED" as const, exit_code: 0, stdout: "Passed!  - Failed: 0, Passed: 1, Skipped: 0, Total: 1, Duration: 10 ms" };
    expect(dedeHostResults(dotnet, run)).toMatchObject({ value: { verdict: "passing-tests", passed: 1, executed: 1, complete: true } });
    expect(dedeHostResults(dotnet, { ...run, stdout: "build succeeded" })).toMatchObject({ value: { verdict: "parser-failure" } });
    expect(dedeHostResults(dotnet, { ...run, stdout: run.stdout.replace("Total: 1", "Total: 3") })).toMatchObject({ value: { verdict: "incomplete-report" } });
    expect(dedeHostResults(dotnet, { ...run, exit_code: 1, stdout: "Failed! - Failed: 1, Passed: 0, Skipped: 0, Total: 1" })).toMatchObject({ value: { verdict: "assertion-failure", failed: 1 } });
  });
  it.each([
    ["passing-tests", tap(1, 1, 0), 0],
    ["assertion-failure", tap(1, 0, 1), 1],
    ["process-failure", tap(1, 1, 0), 1],
    ["process-failure", tap(1, 1, 0), 2],
    ["process-failure", tap(1, 1, 0), 127],
    ["process-failure", tap(1, 1, 0), 137],
    ["process-failure", tap(1, 1, 0), 139],
    ["zero-tests", tap(0, 0, 0), 0],
    ["cancelled-tests", tap(1, 0, 0, 0, 1), 1],
    ["incomplete-report", tap(2, 1, 0), 0],
    ["parser-failure", "TAP version 13\nok 1 - no summary\n", 0],
  ])("interprets exit code %s with its existing test-result verdict", (verdict, stdout, code) => {
    expect(result(stdout, code)).toMatchObject({ status: "available", value: { authority: "CDAS", verdict } });
  });
  it("retains counts and individual outcomes, excluding parser configuration from the observation reference", () => {
    const parsed = result(tap(2, 1, 0, 0, 0, 1));
    expect(parsed).toMatchObject({ status: "available", value: { discovered: 2, executed: 1, passed: 1, failed: 0, skipped: 0, complete: true, individual: [{ name: "first", outcome: "passed" }, { name: "later # TODO", outcome: "skipped" }] } });
    if (parsed.status === "available" && parsed.value.parser.status === "available") expect(parsed.value.parser.value).not.toHaveProperty("configuration");
  });
  it("does not turn timeout, truncated output or absent parser knowledge into passing tests", () => {
    expect(dedeHostResults(command, { stdout: tap(1, 1, 0), exit_code: null, outcome: "TIMEOUT" })).toMatchObject({ value: { verdict: "execution-incomplete", complete: false } });
    expect(dedeHostResults(command, { stdout: tap(1, 1, 0), exit_code: null, outcome: "EXITED" })).toMatchObject({ value: { verdict: "process-failure", complete: true } });
    expect(dedeHostResults(command, { stdout: tap(1, 1, 0), exit_code: null, outcome: "OUTPUT_LIMIT" })).toMatchObject({ value: { verdict: "incomplete-report", complete: false } });
    expect(dedeHostResults({ ...command, parser: { status: "unsupported", reason: "Unknown format" } }, { stdout: "", exit_code: 0, outcome: "EXITED" })).toMatchObject({ value: { verdict: "parser-unavailable", complete: false } });
    expect(dedeHostResults({ ...command, purpose: "build" }, { stdout: "", exit_code: 0, outcome: "EXITED" }).status).toBe("absent");
  });
  it("evaluates supported JSON counts and rejects malformed/inconsistent reports", () => {
    const json = { ...command, parser: { status: "available" as const, value: { id: "jest-json", version: "1", format: "json" } } };
    const run = { stdout: JSON.stringify({ numTotalTests: 3, numPassedTests: 1, numFailedTests: 1, numPendingTests: 1 }), exit_code: 1, outcome: "EXITED" as const };
    expect(dedeHostResults(json, run)).toMatchObject({ value: { verdict: "assertion-failure", discovered: 3, executed: 2, failed: 1 } });
    expect(dedeHostResults(json, { ...run, stdout: "{}" })).toMatchObject({ value: { verdict: "parser-failure" } });
    expect(dedeHostResults(json, { ...run, stdout: run.stdout.replace('"numTotalTests":3', '"numTotalTests":4') })).toMatchObject({ value: { verdict: "incomplete-report" } });
  });
});
