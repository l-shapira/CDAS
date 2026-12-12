import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildReport, reportName } from "../src/report-builder.js";
import { recordAndReport } from "../src/report-record.js";
import { TOOL_NAMES } from "../src/status.js";

const TMP = testTempPath(import.meta.url, "report-auto-tests");
const toolResult = (o: unknown, isError = false) => ({ content: [{ type: "text", text: typeof o === "string" ? o : JSON.stringify(o) }], isError });

describe("the automatic report", () => {
  let cache: string;
  let root: string;
  let saved: string | undefined;
  let savedReports: string | undefined;
  beforeEach(() => {
    // These tests check the default (<cache root>/reports) with their own temporary cache root, so the suite-wide CDAS_REPORTS_DIR is lifted.
    savedReports = process.env.CDAS_REPORTS_DIR;
    delete process.env.CDAS_REPORTS_DIR;
    mkdirSync(TMP, { recursive: true });
    cache = mkdtempSync(join(TMP, "cache-"));
    root = mkdtempSync(join(TMP, "proj-"));
    saved = process.env.CDAS_CACHE_ROOT;
    process.env.CDAS_CACHE_ROOT = cache;
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.CDAS_CACHE_ROOT; else process.env.CDAS_CACHE_ROOT = saved;
    if (savedReports !== undefined) process.env.CDAS_REPORTS_DIR = savedReports;
    rmSync(cache, { recursive: true, force: true });
    rmSync(root, { recursive: true, force: true });
  });

  it("reports whatever has run and lists the rest as not run, with no invented reason", () => {
    const text = buildReport("demo", "E:/x/demo", [{ tool: "cdas_inventory", args: { root: "E:/x/demo" }, isError: false, ms: 1200, text: JSON.stringify({ files: { total: 3 }, endpoints: [], gate: { clean: true, blockers: [] } }) }], "2026-10-31T00:00:00.000Z");
    expect(text).toContain("Completed 1; with findings 0; incomplete 0; errored 0; refused 0; not run " + (TOOL_NAMES.length - 1) + " (of " + TOOL_NAMES.length + ").");
    expect(text).toMatch(/cdas_inventory\s+\[COMPLETED\] COMPLETED: 3 files/);
    expect(text).toMatch(/cdas_test\s+NOT RUN\s*$/m);
    expect(text).toContain("SECTION 4. TOOLS NOT RUN FOR THIS CODEBASE");
    expect(text).not.toMatch(/^cdas_\w+ +NOT RUN[ \t]+\S/m);
  });

  it("lists source-located results and keeps a tool error visible", () => {
    const res = { rules: [{ rule_id: "R1", message: "bad call", location: { path: "a.py", line: 4, column: 1 }, status: "FAIL" }] };
    const text = buildReport("demo", "E:/x/demo", [
      { tool: "cdas_get_context", args: {}, isError: false, ms: 5, text: JSON.stringify(res) },
      { tool: "cdas_build", args: {}, isError: true, ms: 9, text: "BLOCKED: nope" },
    ]);
    expect(text).toContain("a.py:4:1   [FAIL]");
    expect(text).toMatch(/cdas_build\s+\[ERROR\] TOOL ERROR: BLOCKED: nope/);
  });

  it("writes the report outside the project after a completed request, and grows it with the next one", () => {
    recordAndReport("cdas_inventory", { root }, toolResult({ files: { total: 2 }, endpoints: [], gate: { clean: true, blockers: [] } }), 10, undefined);
    const dir = join(cache, "reports");
    const file = join(dir, `cdas-report-${reportName(root)}.txt`);
    expect(existsSync(file)).toBe(true);
    expect(readdirSync(root)).toEqual([]);
    expect(readFileSync(file, "utf8")).toContain("Completed 1; with findings 0;");
    recordAndReport("cdas_get_context", { root }, toolResult({ digest: "abc" }), 10, undefined);
    const after = readFileSync(file, "utf8");
    expect(after).toContain("Completed 2; with findings 0;");
    expect(after).toContain("COMPLETED: context envelope digest abc");
  });

  it("keeps the latest result of a tool when it runs again", () => {
    recordAndReport("cdas_test", { root }, toolResult({ status: "AWAITING_APPROVAL", commands: [] }), 10, undefined);
    recordAndReport("cdas_test", { root }, toolResult({ status: "EXECUTED", commands: [{ command: "npm run build", outcome: "EXITED", exit_code: 0 }] }), 10, undefined);
    const text = readFileSync(join(cache, "reports", `cdas-report-${reportName(root)}.txt`), "utf8");
    expect(text).toMatch(/cdas_test\s+\[COMPLETED\] EXECUTED \(1\/1 commands exit 0\)/);
    expect(text).not.toContain("AWAITING_APPROVAL");
  });

  it("does nothing for a request with no project folder, and never throws", () => {
    expect(() => recordAndReport("cdas_get_status", {}, toolResult("x"), 1, undefined)).not.toThrow();
    expect(existsSync(join(cache, "reports"))).toBe(false);
    expect(() => recordAndReport("cdas_inventory", { root }, undefined, 1, { reports_dir: "\0bad" } as never)).not.toThrow();
  });
});
