import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildResultFromTest } from "../src/build-from-test.js";
import { computeBuildId } from "../src/build-id.js";
import { buildReport, classifyResult, reportName, type StoredResult } from "../src/report-builder.js";
import { recordAndReport, recordForRoot } from "../src/report-record.js";
import { beginRun, endRun, runDirFor } from "../src/run-state.js";
import { TOOL_NAMES } from "../src/status.js";
import { runTestSweep } from "../src/test-sweep.js";

const TMP = testTempPath(import.meta.url, "report-trust-tests");
const toolResult = (o: unknown, isError = false) => ({ content: [{ type: "text", text: typeof o === "string" ? o : JSON.stringify(o) }], isError });
const stored = (tool: string, o: unknown, extra: Partial<StoredResult> = {}): StoredResult => ({ tool, args: {}, isError: false, ms: 10, text: typeof o === "string" ? o : JSON.stringify(o), ...extra });

it("keeps whole-tree intake outside a sweep with explicit source exclusions", async () => {
  const root = import.meta.dirname;
  const deny = ["evidence/**"];
  const calls: unknown[] = [];
  const tools = ["cdas_record_inception_snapshot", "cdas_submission_report", "cdas_acknowledge_submission", "cdas_inventory"].map(name => ({
    name, schema: { root: { safeParse: () => ({ success: true }) } }, call: async (args: unknown) => {
      calls.push({ name, args });
      return toolResult({ status: "COMPLETED" });
    },
  }));
  const rows = await runTestSweep({ root, deny, authorized: true, tools });
  expect(calls).toEqual([{ name: "cdas_inventory", args: { root, deny } }]);
  expect(rows.find(entry => entry.tool === "cdas_record_inception_snapshot")).toMatchObject({ status: "COMPLETED", headline: "NOT_APPLICABLE", invoked: false });
  for (const row of rows.filter(entry => ["cdas_submission_report", "cdas_acknowledge_submission"].includes(entry.tool))) {
    expect(row).toMatchObject({ status: "NOT_RUN", invoked: false, reason: expect.stringContaining("explicit exclusions") });
  }
});

it("does not construct placeholder inputs for conditional tools and passes through an explicit toolchain operation", async () => {
  const names = ["cdas_validate_finding", "cdas_run_poc", "cdas_chain_findings", "cdas_replay_request", "cdas_toolchain"];
  const calls: Array<{ name: string; args: unknown }> = [];
  const tools = names.map(name => ({ name, schema: undefined, call: async (args: unknown) => {
    calls.push({ name, args });
    return toolResult({ status: "COMPLETED" });
  } }));
  const sweep = { root: import.meta.dirname, authorized: true, tools };
  const skipped = await runTestSweep(sweep);
  expect(skipped.map(row => row.tool)).toEqual(names);
  expect(skipped.every(row => row.status === "NOT_RUN" && !row.invoked && !row.returned && row.reason)).toBe(true);
  expect(calls).toEqual([]);
  const operation = { operation: "inventory" };
  const explicit = await runTestSweep({ ...sweep, toolchain: operation });
  expect(calls).toEqual([{ name: "cdas_toolchain", args: operation }]);
  expect(explicit.at(-1)).toMatchObject({ tool: "cdas_toolchain", invoked: true, returned: true });
});

describe("R1 build identity", () => {
  let dir: string;
  beforeEach(() => { mkdirSync(TMP, { recursive: true }); dir = mkdtempSync(join(TMP, "pk-")); mkdirSync(join(dir, "a", "dist"), { recursive: true }); writeFileSync(join(dir, "a", "dist", "x.js"), "one"); });
  afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

  it("is stable across calls and 16 hex characters", () => {
    const a = computeBuildId(dir);
    expect(a).toMatch(/^[0-9a-f]{16}$/);
    expect(computeBuildId(dir)).toBe(a);
  });
  it("changes when a compiled file changes or is added", () => {
    const a = computeBuildId(dir);
    writeFileSync(join(dir, "a", "dist", "x.js"), "two");
    const b = computeBuildId(dir);
    expect(b).not.toBe(a);
    mkdirSync(join(dir, "b", "dist"), { recursive: true });
    writeFileSync(join(dir, "b", "dist", "y.js"), "z");
    expect(computeBuildId(dir)).not.toBe(b);
  });
  it("ignores non-js files and reports UNKNOWN (never throws) when there is nothing to read", () => {
    const a = computeBuildId(dir);
    writeFileSync(join(dir, "a", "dist", "x.d.ts"), "types");
    expect(computeBuildId(dir)).toBe(a);
    expect(computeBuildId(join(dir, "does-not-exist"))).toBe("UNKNOWN");
    expect(computeBuildId(join(dir, "a", "dist"))).toBe("UNKNOWN");
  });
});

describe("R4 classifyResult, one case per tool family", () => {
  it("build/test: EXECUTED completes, EXECUTION_FAILED is a finding, unapproved/blocked is incomplete", () => {
    expect(classifyResult("cdas_test", { status: "EXECUTED", commands: [] }, false).status).toBe("COMPLETED");
    expect(classifyResult("cdas_build", { status: "EXECUTION_FAILED", reasons: ["npm run build exited 1"] }, true).status).toBe("COMPLETED_WITH_FINDINGS");
    expect(classifyResult("cdas_test", { status: "AWAITING_APPROVAL", reasons: ["approve the download"] }, true)).toEqual({ status: "INCOMPLETE", reason: "AWAITING_APPROVAL: approve the download" });
    expect(classifyResult("cdas_build", { status: "BLOCKED", reasons: ["no root"] }, true).status).toBe("INCOMPLETE");
  });
  it("runtime families: TARGET_NOT_READY and TIME_BUDGET_CAPPED are incomplete, not completed", () => {
    const notReady = { result: { status: "NOT_PERFORMED", reasons: ["TARGET_NOT_READY: the declared target did not become ready"] } };
    for (const t of ["cdas_test_transport", "cdas_test_buffer", "cdas_test_authorization", "cdas_run_adversarial", "cdas_test_crash", "cdas_test_webhooks"]) {
      expect(classifyResult(t, notReady, false).status).toBe("INCOMPLETE");
    }
    expect(classifyResult("cdas_run_adversarial", { reasons: ["TIME_BUDGET_CAPPED: work was stopped by a time budget"], result: { status: "PASS" } }, false).status).toBe("INCOMPLETE");
  });
  it("inventory/context family: clean answers complete; a located finding is completed with findings", () => {
    expect(classifyResult("cdas_inventory", { files: { total: 3 }, endpoints: [], gate: { clean: true, blockers: [] } }, false).status).toBe("COMPLETED");
    expect(classifyResult("cdas_get_context", { digest: "abc" }, false).status).toBe("COMPLETED");
    const located = { rules: [{ rule_id: "R1", message: "bad call", location: { path: "a.py", line: 4 }, status: "FAIL" }] };
    expect(classifyResult("cdas_analyze_python", located, false).status).toBe("COMPLETED_WITH_FINDINGS");
  });
  it("supply chain: vulnerabilities are findings; a scanner that was not performed is incomplete", () => {
    expect(classifyResult("cdas_supply_chain_review", { receipt: { scanner_findings: { vulnerabilities: [{ id: "CVE-1" }], secrets: [] } } }, false).status).toBe("COMPLETED_WITH_FINDINGS");
    expect(classifyResult("cdas_supply_chain_review", { receipt: { scanners: [{ tool: "osv_scanner", outcome: "NOT_PERFORMED" }], scanner_findings: { vulnerabilities: [] } } }, false).status).toBe("INCOMPLETE");
  });
  it("design and gate family: FAIL is a finding; a real error is ERROR", () => {
    expect(classifyResult("cdas_evaluate_design", { details: { overall_result: "FAIL" } }, false).status).toBe("COMPLETED_WITH_FINDINGS");
    expect(classifyResult("cdas_submit_human_decision", { status: "INVALID_SIGNATURE" }, true).status).toBe("ERROR");
    expect(classifyResult("cdas_get_status", "boom", true).status).toBe("ERROR");
    expect(classifyResult("cdas_get_status", { tools: [] }, false).status).toBe("COMPLETED");
  });
  it("stage 12 / misc: plain-text success completes; an empty object completes", () => {
    expect(classifyResult("cdas_view_reports", null, false).status).toBe("COMPLETED");
    expect(classifyResult("cdas_replay_request", {}, false).status).toBe("COMPLETED");
  });
});

describe("the report header does not overstate (baseline shapes)", () => {
  it("never claims 36 of 40 when most runtime tools reported TARGET_NOT_READY", () => {
    const notReady = { result: { status: "NOT_PERFORMED", reasons: ["TARGET_NOT_READY: the declared target did not become ready"] } };
    const runtime = ["cdas_mutate_request", "cdas_test_contract", "cdas_run_adversarial", "cdas_test_authorization", "cdas_test_workflow", "cdas_test_concurrency", "cdas_endpoint_coverage", "cdas_test_webhooks", "cdas_test_transport", "cdas_test_buffer", "cdas_test_crash"];
    const rest = TOOL_NAMES.filter((t) => !runtime.includes(t)).slice(0, 25);
    const all = [...runtime.map((t) => stored(t, notReady, { run_id: "R1" })), ...rest.map((t) => stored(t, { digest: "x" }, { run_id: "R1" }))];
    const text = buildReport("demo", "E:/x/demo", all, "2026-11-04T00:00:00.000Z", [], { runId: "R1", buildId: "abcd1234abcd1234" });
    expect(text).toContain("incomplete 11;");
    expect(text).toContain(`Completed 25;`);
    expect(text).not.toMatch(/Completed 36/);
    expect(text).toContain("Run R1, build abcd1234abcd1234.");
    expect(text).toContain("WHAT NEEDS YOUR ATTENTION");
    expect(text).toContain("2. INCOMPLETE TOOLS (11)");
    expect(text).toMatch(/- cdas_test_buffer: .*TARGET_NOT_READY/);
  });
  it("a tool fault is listed first, before incomplete tools and findings", () => {
    const text = buildReport("demo", "E:/x/demo", [
      stored("cdas_get_context", "kaboom", { isError: true, run_id: "R1" }),
      stored("cdas_test_buffer", { reasons: ["TARGET_NOT_READY: x"] }, { run_id: "R1" }),
    ], "t", [], { runId: "R1" });
    expect(text.indexOf("1. TOOL FAULTS (1)")).toBeGreaterThan(-1);
    expect(text.indexOf("1. TOOL FAULTS")).toBeLessThan(text.indexOf("2. INCOMPLETE TOOLS"));
  });
  it("a tool that refused a stand-in input is not listed as a CDAS fault and not counted as errored", () => {
    const text = buildReport("demo", "E:/x/demo", [
      stored("cdas_validate_finding", { status: "INCONCLUSIVE", reasons: ["FINDING_NOT_FOUND"] }, { isError: true, run_id: "R1" }),
      stored("cdas_get_context", "kaboom", { isError: true, run_id: "R1" }),
    ], "t", [{ tool: "cdas_validate_finding", status: "ERROR", probe: "probe inputs: no real finding id" }], { runId: "R1" });
    expect(text).toContain("1. TOOL FAULTS (1)");
    expect(text).not.toMatch(/- cdas_validate_finding: .*\n\s+What to do: .*report it as a CDAS defect/);
    expect(text).toContain("errored 1;");
    expect(text).toContain("refused a stand-in input 1;");
    expect(text).toContain("Not faults: 1 tool(s) refused the stand-in input");
  });
  it("names the real cause when the sweep only kept a generic 'status is X' reason", () => {
    const text = buildReport("demo", "E:/x/demo", [
      stored("cdas_test_crash", { status: "NOT_PERFORMED", reasons: ["ADVERSARY_CONFIG_MISSING: .cdas/adversary.json not found"] }, { run_id: "R1" }),
    ], "t", [{ tool: "cdas_test_crash", status: "INCOMPLETE", reason: "status is NOT_PERFORMED" }], { runId: "R1" });
    expect(text).toMatch(/- cdas_test_crash: ADVERSARY_CONFIG_MISSING/);
    expect(text).not.toMatch(/- cdas_test_crash: status is NOT_PERFORMED/);
  });
  it("uses the sweep's status for a gate step and reads the older RAN spelling as COMPLETED", () => {
    const text = buildReport("demo", "E:/x/demo", [stored("cdas_revoke_decision", { status: "REVOKED" }, { isError: true, run_id: "R1" })], "t", [{ tool: "cdas_revoke_decision", status: "RAN" }], { runId: "R1" });
    expect(text).toContain("Completed 1;");
    expect(text).toContain("errored 0;");
  });
  it("excludes stored results from other runs instead of linking them into this report", () => {
    const text = buildReport("demo", "E:/x/demo", [
      stored("cdas_inventory", { files: { total: 1 } }, { run_id: "OLD", recorded_at: "2026-11-03T01:00:00.000Z", build_id: "aaaaaaaaaaaaaaaa" }),
      stored("cdas_get_context", { digest: "d" }, { run_id: "standalone", recorded_at: "2026-11-04T02:00:00.000Z", build_id: "bbbbbbbbbbbbbbbb" }),
      stored("cdas_environment_plan", { resolution: { units: [] } }),
    ], "t", [], { runId: "NEW", buildId: "bbbbbbbbbbbbbbbb" });
    expect(text).not.toContain("RESULTS NOT FROM THIS RUN");
    expect(text).not.toContain("from an earlier run");
    expect(text).not.toContain("recorded outside the cdas_test run");
    expect(text).not.toContain("written by CDAS build aaaaaaaaaaaaaaaa");
    expect(text).not.toContain("run unknown (stored by an older CDAS build)");
  });
});

describe("saved sweep replay", () => {
  it("derives build evidence from executed build actions", () => {
    const prepare = { command: "cmake -S . -B build", purpose: "prepare", outcome: "EXITED", exit_code: 0 };
    const blocked = { command: "npm run build", purpose: "build", outcome: "PREREQUISITE_BLOCKED", exit_code: null };
    const build = { command: "python -m build", purpose: "build", outcome: "EXITED", exit_code: 0 };
    expect(JSON.parse(buildResultFromTest(JSON.stringify({ commands: [prepare, blocked] })))).toMatchObject({
      status: "BUILD_NOT_RUN", commands: [], reasons: [expect.stringContaining("Build did not run")],
    });
    expect(JSON.parse(buildResultFromTest(JSON.stringify({ commands: [prepare, blocked, build] })))).toMatchObject({
      status: "EXECUTED", commands: [build],
    });
    const stopped = buildResultFromTest(JSON.stringify({ commands: [prepare, blocked] }));
    const report = buildReport("replay", "E:/fixture", [stored("cdas_build", stopped, { isError: true })], "fixed",
      [{ tool: "cdas_build", status: "INCOMPLETE", invoked: false, returned: false, causedBy: "cdas_test" }]);
    expect(report).toMatch(/cdas_build\s+\[INCOMPLETE\] BUILD_NOT_RUN/);
    expect(report).not.toContain("TOOL ERROR: BUILD_NOT_RUN");
  });
  it("keeps a genuine refusal and a first binding divergence distinct when replaying a saved sweep", () => {
    const rows = JSON.parse(JSON.stringify([
      { tool: "cdas_validate_finding", status: "REFUSED", invoked: true, returned: true },
      { tool: "cdas_trace_dataflow", status: "COMPLETED_WITH_FINDINGS", invoked: true, returned: true },
      { tool: "cdas_toolchain", status: "NOT_RUN", invoked: false, returned: false },
    ]));
    const report = buildReport("replay", "E:/fixture", [
      stored("cdas_trace_dataflow", { findings: [{ path: "wrong.js", line: 1, message: "Foreign finding" }] }, {
        run_id: "R1", discovery: { source_binding_digest: "foreign", scope_identity: "different" },
      }),
      stored("cdas_toolchain", { ok: true }, { run_id: "standalone" }),
    ], "fixed", rows, { runId: "R1", runRecord: {
      schema: "cdas.execution_run.v1", run_id: "R1", pid: 1, started_at: "fixed", ended_at: "fixed",
      status: "COMPLETED", report_path: null, report_error: null, results: [],
      identity: { source_binding_digest: "original", dede_export_digest: null, scope_identity: "selected", policy_identity: null,
        config_identity: "a".repeat(64), host_environment: { os: "linux", architecture: "x64", node_runtime: "test" }, requested_scope: rows.map((row: { tool: string }) => row.tool) },
    } });
    expect(report).toContain("incomplete 1; errored 0; refused 1;");
    expect(report).toContain("cdas_trace_dataflow: INCOMPLETE; invoked=true; returned=true — Identity mismatch at source_binding_digest");
    expect(report).toContain("cdas_validate_finding: REFUSED; invoked=true; returned=true");
    expect(report).toContain("cdas_toolchain: NOT_RUN; invoked=false; returned=false");
    expect(report).not.toContain("Foreign finding");
  });
});

describe("R2/R3/R4 on disk", () => {
  let cache: string;
  let root: string;
  let savedCache: string | undefined;
  let savedReports: string | undefined;
  beforeEach(() => {
    savedReports = process.env.CDAS_REPORTS_DIR;
    delete process.env.CDAS_REPORTS_DIR;
    mkdirSync(TMP, { recursive: true });
    cache = mkdtempSync(join(TMP, "cache-"));
    root = mkdtempSync(join(TMP, "proj-"));
    savedCache = process.env.CDAS_CACHE_ROOT;
    process.env.CDAS_CACHE_ROOT = cache;
  });
  afterEach(() => {
    if (savedCache === undefined) delete process.env.CDAS_CACHE_ROOT; else process.env.CDAS_CACHE_ROOT = savedCache;
    if (savedReports !== undefined) process.env.CDAS_REPORTS_DIR = savedReports;
    rmSync(cache, { recursive: true, force: true });
    rmSync(root, { recursive: true, force: true });
  });
  const reportText = (): string => readFileSync(join(cache, "reports", `cdas-report-${reportName(root)}.txt`), "utf8");

  it("R3: a second run on the same folder is refused with the first run's id; different folders run in parallel; release frees the lock", () => {
    const other = mkdtempSync(join(TMP, "proj-"));
    try {
      const a = beginRun(root);
      expect(a.ok).toBe(true);
      if (!a.ok) return;
      const again = beginRun(root);
      expect(again.ok).toBe(false);
      if (again.ok) return;
      expect(again.existing.run_id).toBe(a.run.run_id);
      expect(again.existing.started_at).toBe(a.run.started_at);
      // the same folder spelled differently is the same project
      const equivalent = process.platform === "win32" ? root.replace(/\//g, "\\").toUpperCase() : `${root}/../${basename(root)}`;
      expect(beginRun(equivalent).ok).toBe(false);
      const b = beginRun(other);
      expect(b.ok).toBe(true);
      if (b.ok) endRun(other, b.run);
      endRun(root, a.run);
      const c = beginRun(root);
      expect(c.ok).toBe(true);
      if (c.ok) endRun(root, c.run);
    } finally { rmSync(other, { recursive: true, force: true }); }
  });
  it("R3: the lock is released after a throw (try/finally as the handler uses it)", () => {
    const a = beginRun(root);
    expect(a.ok).toBe(true);
    if (!a.ok) return;
    try { try { throw new Error("boom"); } finally { endRun(root, a.run); } } catch { /* expected */ }
    const b = beginRun(root);
    expect(b.ok).toBe(true);
    if (b.ok) endRun(root, b.run);
  });
  it("R3: a lock held by another live process refuses (another server process); a dead one is taken over", () => {
    const dir = runDirFor(root);
    writeFileSync(join(dir, "run.lock.json"), JSON.stringify({ run_id: "FOREIGN", started_at: "2026-11-04T00:00:00.000Z", pid: 999999 }));
    const refused = beginRun(root, () => true);
    expect(refused.ok).toBe(false);
    if (!refused.ok) expect(refused.existing.run_id).toBe("FOREIGN");
    const taken = beginRun(root, () => false);
    expect(taken.ok).toBe(true);
    if (taken.ok) { expect(taken.run.run_id).not.toBe("FOREIGN"); endRun(root, taken.run); }
  });
  it("R2: an old-format stored file (no run id) is not linked into a new independent report", () => {
    writeFileSync(join(runDirFor(root), "cdas_inventory.json"), JSON.stringify({ tool: "cdas_inventory", args: { root }, isError: false, ms: 3, text: JSON.stringify({ files: { total: 2 }, endpoints: [], gate: { clean: true, blockers: [] } }) }));
    recordAndReport("cdas_get_context", { root }, toolResult({ digest: "x" }), 5, undefined);
    const text = reportText();
    expect(text).not.toContain("COMPLETED: 2 files");
    expect(text).not.toContain("run unknown (stored by an older CDAS build)");
  });
  it("R2: a standalone call after the run is recorded independently", () => {
    const run = beginRun(root);
    if (!run.ok) throw new Error("run not started");
    recordAndReport("cdas_inventory", { root }, toolResult({ files: { total: 1 }, endpoints: [], gate: { clean: true, blockers: [] } }), 5, undefined);
    endRun(root, run.run);
    recordAndReport("cdas_get_context", { root }, toolResult({ digest: "later" }), 5, undefined);
    const text = reportText();
    expect(text).toMatch(/cdas_get_context\s+\[COMPLETED\]/);
    expect(text).not.toMatch(/cdas_inventory\s+\[COMPLETED/);
    expect(text).not.toContain("earlier run");
  });
  it("R3: a refused second cdas_test is not stored over the running run's result", () => {
    recordAndReport("cdas_test", { root }, toolResult({ status: "EXECUTED", commands: [] }), 5, undefined);
    recordAndReport("cdas_test", { root }, toolResult({ status: "RUN_IN_PROGRESS", run_id: "x" }, true), 5, undefined);
    expect(reportText()).toMatch(/cdas_test\s+\[COMPLETED\] EXECUTED/);
    expect(reportText()).not.toContain("RUN_IN_PROGRESS");
  });
  it("R4: tools with no project folder of their own are recorded under the folder the run names, without it in their own args", () => {
    recordForRoot(root, "cdas_get_status", {}, toolResult({ stage: 14, tools: [] }), 2, undefined);
    recordForRoot(root, "cdas_acknowledge_submission", { submission_id: "s1" }, toolResult({ status: "ACKNOWLEDGED" }), 2, undefined);
    const text = reportText();
    expect(text).toMatch(/cdas_get_status\s+\[COMPLETED\]/);
    expect(text).toMatch(/cdas_acknowledge_submission\s+\[COMPLETED\]/);
    expect(text).toContain("args={}");
    expect(text).not.toMatch(/cdas_get_status +NOT RUN/);
  });
});
