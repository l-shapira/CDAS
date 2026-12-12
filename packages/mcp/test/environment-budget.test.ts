import { describe, expect, it } from "vitest";
import { cdasSelfTestSkip, commandTimeout, DEFAULT_RUN_BUDGET_MS, ecosystemMismatch, ECOSYSTEM_RESERVE_MS, MIN_COMMAND_MS, runBudgetMs, skippedTestLines, skippedTestNote, timeBudgetSkip, TOOL_GAP_CANDIDATES } from "../src/environment-execution.js";

describe("run-level time budget and NOT_TESTED outcomes", () => {
  it("defaults to 360 minutes with a 10 minute reserve per waiting ecosystem", () => {
    expect(DEFAULT_RUN_BUDGET_MS).toBe(360 * 60_000);
    expect(ECOSYSTEM_RESERVE_MS).toBe(10 * 60_000);
    expect(runBudgetMs(undefined)).toBe(DEFAULT_RUN_BUDGET_MS);
    expect(runBudgetMs("")).toBe(DEFAULT_RUN_BUDGET_MS);
  });

  it("accepts a whole number of ms between 5 minutes and 6 hours; anything else falls back to the default", () => {
    expect(runBudgetMs("1800000")).toBe(1_800_000);
    for (const bad of ["abc", "1.5", "-1", "0", "299999", "21600001", "1e3"]) expect(runBudgetMs(bad)).toBe(DEFAULT_RUN_BUDGET_MS);
  });

  it("cuts a command's time to what is left before the deadline, and refuses to start one with too little", () => {
    const limit = 30 * 60_000;
    expect(commandTimeout(limit, 0, undefined)).toBe(limit);
    expect(commandTimeout(limit, 0, 60 * 60_000)).toBe(limit);
    expect(commandTimeout(limit, 40 * 60_000, 60 * 60_000)).toBe(20 * 60_000);
    expect(commandTimeout(limit, 0, MIN_COMMAND_MS)).toBe(MIN_COMMAND_MS);
    expect(commandTimeout(limit, 1, MIN_COMMAND_MS)).toBeNull();
    expect(commandTimeout(limit, 70 * 60_000, 60 * 60_000)).toBeNull();
  });

  it("an earlier ecosystem cannot use the reserve of the ones after it", () => {
    const start = 0, budget = DEFAULT_RUN_BUDGET_MS, waiting = 2;
    const firstDeadline = start + budget - ECOSYSTEM_RESERVE_MS * waiting;
    // 30 minute test command at minute 15: allowed its full 30 minutes (deadline is minute 100)
    expect(commandTimeout(30 * 60_000, 15 * 60_000, firstDeadline)).toBe(30 * 60_000);
    // 30 minute test command at minute 330: cut to the 10 minutes left before the deadline
    expect(commandTimeout(30 * 60_000, 330 * 60_000, firstDeadline)).toBe(10 * 60_000);
    // with less than MIN_COMMAND_MS left: not started
    expect(commandTimeout(30 * 60_000, firstDeadline - MIN_COMMAND_MS + 1, firstDeadline)).toBeNull();
    // the second ecosystem still has its own 10 minutes after the first has used everything it may
    const secondDeadline = start + budget - ECOSYSTEM_RESERVE_MS * (waiting - 1);
    expect(commandTimeout(30 * 60_000, firstDeadline, secondDeadline)).toBe(ECOSYSTEM_RESERVE_MS);
  });

  it("a command whose program is not in the image is NOT_TESTED.ECOSYSTEM_MISMATCH, naming the program and image, and claims nothing", () => {
    const nt = ecosystemMismatch("dotnet", ["node"], "dotnet build --no-restore");
    expect(nt.code).toBe("NOT_TESTED.ECOSYSTEM_MISMATCH");
    expect(nt.project).toBe("dotnet build --no-restore");
    expect(nt.reason).toContain("'dotnet'");
    expect(nt.reason).toContain("node image");
    expect(nt.instead).toContain("NOT TESTED");
    expect(nt.instead).not.toMatch(/\bpassed\b(?! and not failed)/);
    expect(ecosystemMismatch("cmake", [], "cmake --build build").reason).toContain("unknown image");
  });

  it("work the time budget left no time for is NOT_TESTED.TIME_BUDGET with the budget in minutes", () => {
    const nt = timeBudgetSkip("the dotnet part", DEFAULT_RUN_BUDGET_MS);
    expect(nt.code).toBe("NOT_TESTED.TIME_BUDGET");
    expect(nt.reason).toContain("360 minutes");
    expect(nt.reason).toContain("the dotnet part");
  });

  it("probes for dotnet, git, docker and cmake after a failure", () => {
    expect([...TOOL_GAP_CANDIDATES]).toEqual(["dotnet", "git", "docker", "cmake"]);
  });

  it("lists the lines a test run printed to say tests did not run: colours removed, once each, 160 chars, at most 30", () => {
    const esc = String.fromCharCode(27);
    const out = [`${esc}[32m✓${esc}[39m packages/x/test/a.test.ts (3 tests)`, `${esc}[90mDOCKER STAGE 8D TESTS SKIPPED: SANDBOX_UNAVAILABLE: docker not found${esc}[39m`].join("\n");
    const err = ["[environment-execution.test] Docker is not reachable: the image-build tests are skipped", "DOCKER STAGE 8D TESTS SKIPPED: SANDBOX_UNAVAILABLE: docker not found"].join("\n");
    expect(skippedTestLines(out, err)).toEqual(["DOCKER STAGE 8D TESTS SKIPPED: SANDBOX_UNAVAILABLE: docker not found", "[environment-execution.test] Docker is not reachable: the image-build tests are skipped"]);
    expect(skippedTestLines(`SKIPPED ${"x".repeat(200)}`, "")[0]).toHaveLength(160);
    const many = Array.from({ length: 40 }, (_, i) => `GROUP ${i} SKIPPED`).join("\n");
    expect(skippedTestLines(many, "")).toHaveLength(30);
    expect(skippedTestLines("all passed", "")).toEqual([]);
  });

  it("uses summary counts in the note and suppresses duplicate raw path and zero unattributed lines", () => {
    const out = [
      "NOT_TESTED reason=DOCKER_UNAVAILABLE file=packages/mcp/test/stage9d-crash-mcp.test.ts detail=docker SKIPPED here",
      "NOT_PERFORMED reason=DOCKER_CHECK_ERROR file=(global setup) detail=x",
      "  NOT_TESTED    DOCKER_UNAVAILABLE   files=1 skipped_tests=4   a.test.ts (4)",
      "  NOT_TESTED    PATH_DEPENDENT       files=56 tests=unknown   [left out]",
      "  TOTAL skipped tests: 4 = attributed 4 + unattributed 0",
      "PATH-DEPENDENT TESTS SKIPPED: packages/a.test.ts",
      "UNATTRIBUTED files=0",
    ].join("\n");
    expect(skippedTestLines(out, "")).toEqual([
      "NOT_TESTED    DOCKER_UNAVAILABLE   files=1 skipped_tests=4   a.test.ts (4)",
      "NOT_TESTED    PATH_DEPENDENT       files=56 tests=unknown   [left out]",
      "TOTAL skipped tests: 4 = attributed 4 + unattributed 0",
    ]);
    expect(skippedTestNote(out, "")).toBe("NOT TESTED in the sandbox: 4 tests skipped in 1 file; 56 path-dependent files excluded from execution (test count unknown).");
  });

  it("keeps fallback evidence when the summary is absent or malformed", () => {
    const raw = "PATH-DEPENDENT TESTS SKIPPED: a.test.ts\nUNATTRIBUTED files=0";
    expect(skippedTestLines(raw, "")).toEqual(["PATH-DEPENDENT TESTS SKIPPED: a.test.ts", "UNATTRIBUTED files=0"]);
    expect(skippedTestNote(raw, "")).toContain("NOT TESTED in the sandbox: 2 test group(s)");
    const malformed = "NOT_TESTED PATH_DEPENDENT files=x tests=unknown\nTOTAL skipped tests: 4 = attributed 4 + unattributed 0\nPATH-DEPENDENT TESTS SKIPPED: a.test.ts";
    expect(skippedTestLines(malformed, "")).toContain("PATH-DEPENDENT TESTS SKIPPED: a.test.ts");
    expect(skippedTestNote(malformed, "")).toContain("test group(s)");
  });
});

describe("CDAS self-test skips fixtures/ in command discovery only", () => {
  const selfRead = (p: string): string | null => (p === "package.json" ? JSON.stringify({ name: "cdas" }) : null);
  it("applies only to the cdas repository", () => {
    const skip = cdasSelfTestSkip(selfRead)!;
    expect(skip("fixtures/stage4/csharp-api/src/Api/Api.csproj")).toBe(true);
    expect(skip(String.raw`fixtures\stage5\x\Api.csproj`)).toBe(true);
    expect(skip("packages/mcp/package.json")).toBe(false);
    expect(skip("src/fixtures/x.csproj")).toBe(false);
    expect(cdasSelfTestSkip((p) => (p === "package.json" ? JSON.stringify({ name: "other" }) : null))).toBeUndefined();
    expect(cdasSelfTestSkip(() => null)).toBeUndefined();
    expect(cdasSelfTestSkip(() => "{not json")).toBeUndefined();
    expect(cdasSelfTestSkip(undefined)).toBeUndefined();
  });
});
