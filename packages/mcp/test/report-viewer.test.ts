import { testTempPath } from "../../store/test/helpers.js";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  createServer,
  discoverReportFiles,
  resolveReportsDir,
  resolveViewerScriptPath,
  parseCdasReport,
  viewReportsTool,
  formatReportReceiptSection,
  computeReportDigest,
  type ReportViewerResult,
  type ReportCapturedReceipt,
} from "../src/index.js";

describe("cdas_view_reports MCP tool and tools/cdas-report-viewer/cdas_report_viewer.py", () => {
  it("resolves canonical viewer script in tools/cdas-report-viewer/cdas_report_viewer.py", () => {
    const scriptPath = resolveViewerScriptPath();
    expect(scriptPath).toContain(path.join("tools", "cdas-report-viewer", "cdas_report_viewer.py"));
    expect(fs.existsSync(scriptPath)).toBe(true);
  });

  it.each([
    ["passing-tests", 0, "Successful test execution", "AVAILABLE", { status: "available", value: { verdict: "passing-tests", complete: true, passed: 1, failed: 0 } }],
    ["assertion-failure", 1, "Failed tests", "AVAILABLE", { status: "available", value: { verdict: "assertion-failure", complete: true, passed: 0, failed: 1 } }],
    ["process-failure", 137, "Test process failure", "AVAILABLE", { status: "available", value: { verdict: "process-failure", complete: true, passed: 1, failed: 0 } }],
    ["malformed summary", 2, "Incomplete test verification", "AVAILABLE", { status: "available", value: { verdict: "parser-failure", complete: false } }],
    ["timed out", 137, "Test execution was incomplete", "AVAILABLE", { status: "available", value: { verdict: "execution-incomplete", complete: false } }],
    ["execution-incomplete", 137, "Test execution was incomplete", "AVAILABLE", { status: "available", value: { verdict: "passing-tests", complete: true, passed: 1, failed: 0 } }, false],
    ["missing verdict", 0, "Test verdict verification is incomplete", "AVAILABLE", { status: "absent", reason: "No interpreted test verdict was recorded" }],
    ["missing manifest", 0, "Test verdict verification is incomplete", "MISSING_MANIFEST", null],
    ["digest mismatch", 0, "Test verdict verification is incomplete", "DIGEST_MISMATCH", null],
    ["historical report", 0, "Test verdict verification is incomplete", null, null],
  ])("renders the interpreted execution result (%s)", (_name, exitCode, title, status, hostResults, executionComplete) => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "cdas-viewer-execution-"));
    const reportPath = path.join(temp, "cdas-report-fixture.txt");
    const resultLine = status === null ? "" : `  CDAS interpreted test results: ${JSON.stringify({ status, execution_complete: executionComplete ?? true, results: hostResults ? [{ action: "unit:test", purpose: "test", hostResults }] : [] })}\n`;
    const report = [
      "CDAS CODE REVIEW REPORT: fixture",
      "SECTION 1. THE CDAS TOOLS: WHAT RAN AND THE RESULT",
      "cdas_build                             [COMPLETED] EXECUTED (1/1 commands exit 0; image sha256:abc) (1.0s)",
      "cdas_test                              [INCOMPLETE] EXECUTED (0/1 commands exit 0; image sha256:abc) (1.0s)",
      "SECTION 2. RUNNING THE CODE (SANDBOX & STAGE 15 ENVIRONMENT TOOLS): WHAT HAPPENED AND WHAT IS MISSING",
      "cdas_build: EXECUTED",
      "cdas_test: EXECUTED",
      `  - [test] node test.js: EXITED (exit_code=${exitCode})`,
      resultLine.trimEnd(),
      "SECTION 3. SOURCE-LOCATED RESULTS (0 unique; rule/check id + file:line, grouped by id)",
      "Counts by id:",
      "",
    ].filter(Boolean).join("\n");
    fs.writeFileSync(reportPath, report, "utf8");
    try {
      const ts = parseCdasReport(reportPath, report);
      expect(ts.stage15.test_status).toBe("EXECUTED");
      expect(ts.priorities.some((priority) => priority.title === title)).toBe(true);
      if (_name === "passing-tests") expect(ts.priorities.some((priority) => priority.title === "Successful build")).toBe(true);

      const pyRun = spawnSync("python", [resolveViewerScriptPath(), "--summary-json", "--report-dir", temp], { encoding: "utf8" });
      expect(pyRun.status).toBe(0);
      const py = JSON.parse(pyRun.stdout) as { reports: Array<{ stage15: { test_status: string }; priorities: Array<{ title: string }> }> };
      expect(py.reports[0]!.stage15.test_status).toBe("EXECUTED");
      expect(py.reports[0]!.priorities.some((priority) => priority.title === title)).toBe(true);
      if (_name === "passing-tests") expect(py.reports[0]!.priorities.some((priority) => priority.title === "Successful build")).toBe(true);
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });

  it("loads the attached DEDE discovery artifact in the Python report viewer", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cdas-dede-viewer-"));
    const report = path.join(dir, "cdas-report-fixture.txt");
    const details = path.join(dir, "cdas-report-fixture.details");
    fs.mkdirSync(details);
    const payload = JSON.stringify({ schema: "cdas.cdas_report_dede_evidence.v1", profile: { projects: [{ id: "fixture" }] }, environment_discovery: { units: [{ id: "unit" }] } }, null, 2) + "\n";
    const digest = createHash("sha256").update(payload).digest("hex");
    fs.writeFileSync(path.join(details, "dede-discovery.json"), payload);
    fs.writeFileSync(report, `CDAS CODE REVIEW REPORT: fixture\nDEDE Discovery Evidence: cdas-report-fixture.details/dede-discovery.json (SHA-256 ${digest}).\n`);
    const output = spawnSync("python", [resolveViewerScriptPath(), "--summary-json", report], { encoding: "utf8" });
    expect(output.status).toBe(0);
    const parsed = JSON.parse(output.stdout) as { reports: Array<{ dede_discovery_evidence: { status: string; sha256: string } }> };
    expect(parsed.reports[0]!.dede_discovery_evidence).toMatchObject({ status: "AVAILABLE", sha256: digest });
  });

  it("rejects relative report_dir and relative report_paths", async () => {
    const relDir = await viewReportsTool({ report_dir: "relative/dir" });
    expect(relDir.ok).toBe(false);
    expect(relDir.text).toContain("report_dir must be an absolute path");

    const relFile = await viewReportsTool({ report_paths: ["relative/report.txt"] });
    expect(relFile.ok).toBe(false);
    expect(relFile.text).toContain("report_paths entry must be an absolute path");
  });

  it("parses all 5 language codebase reports via MCP tool call and matches Python viewer --summary-json", async () => {
    const reportDir = testTempPath(import.meta.url, "sample-language-reports");
    fs.mkdirSync(reportDir, { recursive: true });
    const digest = `sha256:${"a".repeat(64)}`;
    const samples = [
      { title: "typescript", findings: 14, build: "EXECUTED", test: "EXECUTED", environment: ["[CDAS test harness] .cdas-test-harness.cjs"] },
      { title: "dotnet", findings: 12, build: "EXECUTION_FAILED", environment: ["  - [build] dotnet build: EXITED (exit_code=1)"] },
      { title: "python", findings: 22, build: "EXECUTED", tools: ["cdas_analyze_python COMPLETED: 56 Python files, 920 structures"], environment: ["[CDAS test harness] .cdas-test-harness.py"] },
      { title: "c", findings: 17, build: "BLOCKED", environment: ["[Stage 15e / container verification] WINDOWS_CONTAINMENT_UNAVAILABLE"] },
      { title: "cpp", findings: 7, build: "EXECUTED", results: ["cdas.source.cpp-structure [COMPLETED] findings=107", `image_digest: ${digest}`] },
    ];
    for (const sample of samples) {
      const report = [
        `CDAS CODE REVIEW REPORT: ${sample.title}`,
        "SECTION 1. TOOLS",
        `cdas_build ${sample.build}`,
        `cdas_test ${sample.test ?? "NOT_RUN"}`,
        ...(sample.tools ?? []),
        "SECTION 2. ENVIRONMENT",
        ...(sample.environment ?? []),
        `SECTION 3. SOURCE-LOCATED RESULTS (${sample.findings} unique)`,
        "SECTION 4. KEY RESULTS",
        ...(sample.results ?? []),
      ].join("\n") + "\n";
      fs.writeFileSync(path.join(reportDir, `cdas-report-${sample.title}.txt`), report);
    }
    const server = createServer();
    const client = new Client({ name: "test-viewer-client", version: "0.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await server.connect(st);
    await client.connect(ct);
    try {
      const res = await client.callTool({
        name: "cdas_view_reports",
        arguments: { launch_gui: false, report_dir: reportDir },
      });
      const content = res.content as Array<{ type: string; text: string }>;
      expect(content.length).toBe(1);
      const parsed = JSON.parse(content[0]!.text) as ReportViewerResult;
      expect(parsed.schema).toBe("cdas.report_viewer_result.v1");
      expect(parsed.viewer_script_exists).toBe(true);
      expect(parsed.gui_launched).toBe(false);
      expect(parsed.reports_count).toBe(5);

      const byTitle = new Map(parsed.reports.map((r) => [r.title, r]));
      const titles = samples.map(sample => sample.title).sort();
      expect([...byTitle.keys()].sort()).toEqual(titles);

      // Verify language-specific and Stage 15 details across all 5 reports
      const typescript = byTitle.get("typescript")!;
      expect(typescript.stage15.build_status).toBe("EXECUTED");
      expect(typescript.stage15.test_status).toBe("EXECUTED");
      expect(typescript.stage15.test_harness).toContain(".cdas-test-harness.cjs");
      expect(typescript.unique_findings).toBe("14");

      const dotnet = byTitle.get("dotnet")!;
      expect(dotnet.stage15.build_status).toBe("EXECUTION_FAILED");
      expect(dotnet.stage15.executed_commands).toHaveLength(1);
      expect(dotnet.unique_findings).toBe("12");

      const python = byTitle.get("python")!;
      expect(python.python_analysis.files).toBe("56");
      expect(python.python_analysis.structures).toBe("920");
      expect(python.unique_findings).toBe("22");
      expect(python.stage15.test_harness).toContain(".cdas-test-harness.py");

      const c = byTitle.get("c")!;
      expect(c.unique_findings).toBe("17");
      expect(c.stage15.stage15e_verification).toContain("WINDOWS_CONTAINMENT_UNAVAILABLE");

      const cpp = byTitle.get("cpp")!;
      expect(cpp.cpp_structure_observations).toBe("107");
      expect(cpp.stage15.image_digest).toBe(digest);

      // Also verify the Python script's --summary-json mode produces the same 5 reports
      const pyRun = spawnSync("python", [parsed.viewer_script, "--summary-json", "--report-dir", reportDir], {
        encoding: "utf8",
      });
      expect(pyRun.status).toBe(0);
      const pyJson = JSON.parse(pyRun.stdout) as { reports: Array<{ title: string }> };
      expect(pyJson.reports.map((r) => r.title).sort()).toEqual(titles);
    } finally {
      await client.close();
    }
  });

  describe("Decision D7: Single report directory resolution & validation", () => {
    // These cases check the default itself, so the suite-wide CDAS_REPORTS_DIR (vitest.global-setup.ts) is lifted while they run.
    let savedReports: string | undefined;
    beforeAll(() => { savedReports = process.env.CDAS_REPORTS_DIR; delete process.env.CDAS_REPORTS_DIR; });
    afterAll(() => { if (savedReports !== undefined) process.env.CDAS_REPORTS_DIR = savedReports; });
    const dummyRoot = path.resolve(testTempPath(import.meta.url, "dummy-repo"));

    it("applies default <cache root>/reports (outside the reviewed project) when reports_dir is omitted", () => {
      const saved = process.env.CDAS_CACHE_ROOT;
      process.env.CDAS_CACHE_ROOT = path.resolve(testTempPath(import.meta.url, "cache-test"));
      try {
        const res = resolveReportsDir({}, dummyRoot);
        expect(res.dir).toBe(path.resolve(testTempPath(import.meta.url, "cache-test"), "reports"));
        expect(res.dir.startsWith(dummyRoot)).toBe(false);
      } finally { if (saved === undefined) delete process.env.CDAS_CACHE_ROOT; else process.env.CDAS_CACHE_ROOT = saved; }
      const res = resolveReportsDir({}, dummyRoot);
      expect(res.defaulted).toBe(true);
      expect(res.note).toBe("defaulted: reports_dir");
    });

    it("uses custom valid relative path inside root", () => {
      const res = resolveReportsDir({ reports_dir: "custom/reports" }, dummyRoot);
      expect(res.dir).toBe(path.resolve(dummyRoot, "custom", "reports"));
      expect(res.defaulted).toBe(false);
      expect(res.note).toBeUndefined();
    });

    it("uses custom valid absolute path", () => {
      const abs = path.resolve("E:/custom-abs/reports");
      const res = resolveReportsDir({ reports_dir: abs }, dummyRoot);
      expect(res.dir).toBe(abs);
      expect(res.defaulted).toBe(false);
    });

    it("fails closed with CONFIG_INVALID_REPORTS_DIR for each invalid kind", () => {
      // Empty string
      expect(() => resolveReportsDir({ reports_dir: "" }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );
      expect(() => resolveReportsDir({ reports_dir: "   " }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );

      // Not a string
      expect(() => resolveReportsDir({ reports_dir: 12345 }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );
      expect(() => resolveReportsDir({ reports_dir: true }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );
      expect(() => resolveReportsDir({ reports_dir: {} }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );
      expect(() => resolveReportsDir({ reports_dir: [] }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );

      // NUL byte
      expect(() => resolveReportsDir({ reports_dir: "rep\0orts" }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );

      // Relative path resolving outside root
      expect(() => resolveReportsDir({ reports_dir: "../outside" }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );
      expect(() => resolveReportsDir({ reports_dir: "../../etc" }, dummyRoot)).toThrowError(
        /CONFIG_INVALID_REPORTS_DIR/,
      );
    });

    it("never lists a report outside the resolved single directory", () => {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "cdas-reports-test-"));
      const insideFile = path.join(tempDir, "cdas-report-inside.txt");
      const outsideFile = path.join(os.tmpdir(), "cdas-report-stray-outside.txt");
      fs.writeFileSync(insideFile, "CDAS CODE REVIEW REPORT: inside\n");
      fs.writeFileSync(outsideFile, "CDAS CODE REVIEW REPORT: stray\n");

      try {
        const discovered = discoverReportFiles({ reportDir: tempDir });
        expect(discovered).toEqual([insideFile]);
        expect(discovered).not.toContain(outsideFile);
      } finally {
        if (fs.existsSync(insideFile)) fs.unlinkSync(insideFile);
        if (fs.existsSync(outsideFile)) fs.unlinkSync(outsideFile);
        if (fs.existsSync(tempDir)) fs.rmdirSync(tempDir);
      }
    });

    it("ensures listing order is stable across platforms using plain comparison", () => {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "cdas-reports-sort-"));
      const fileZ = path.join(tempDir, "cdas-report-zeta.txt");
      const fileA = path.join(tempDir, "cdas-report-alpha.txt");
      const fileM = path.join(tempDir, "cdas-report-mu.txt");
      fs.writeFileSync(fileZ, "CDAS CODE REVIEW REPORT: z\n");
      fs.writeFileSync(fileA, "CDAS CODE REVIEW REPORT: a\n");
      fs.writeFileSync(fileM, "CDAS CODE REVIEW REPORT: m\n");

      try {
        const discovered = discoverReportFiles({ reportDir: tempDir });
        expect(discovered).toEqual([fileA, fileM, fileZ]);
      } finally {
        if (fs.existsSync(fileZ)) fs.unlinkSync(fileZ);
        if (fs.existsSync(fileA)) fs.unlinkSync(fileA);
        if (fs.existsSync(fileM)) fs.unlinkSync(fileM);
        if (fs.existsSync(tempDir)) fs.rmdirSync(tempDir);
      }
    });

    it("picks the same directory between Python and MCP viewers for the same config", () => {
      const viewerScript = resolveViewerScriptPath();
      const testRoot = path.resolve(testTempPath(import.meta.url, "gemini-test-root"));
      const tempCfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "cdas-cfg-test-"));
      const cfgPath = path.join(tempCfgDir, "cdas-config.json");

      try {
        // Case 1: Default (no reports_dir in config)
        const mcpDefault = resolveReportsDir({}, testRoot).dir;
        const pyDefaultRun = spawnSync("python", [
          viewerScript,
          "--print-reports-dir",
          "--root",
          testRoot,
        ], { encoding: "utf8" });
        expect(pyDefaultRun.status).toBe(0);
        expect(path.resolve(pyDefaultRun.stdout.trim())).toBe(mcpDefault);

        // Case 2: Custom relative reports_dir in cdas-config.json
        fs.writeFileSync(cfgPath, JSON.stringify({
          schema: "cdas.config.v1",
          memory_dir: "E:\\dummy-mem",
          reports_dir: "custom/subreports",
        }), "utf8");
        const mcpRel = resolveReportsDir({ reports_dir: "custom/subreports" }, testRoot).dir;
        const pyRelRun = spawnSync("python", [
          viewerScript,
          "--print-reports-dir",
          "--config",
          cfgPath,
          "--root",
          testRoot,
        ], { encoding: "utf8" });
        expect(pyRelRun.status).toBe(0);
        expect(path.resolve(pyRelRun.stdout.trim())).toBe(mcpRel);

        // Case 3: Custom absolute reports_dir in cdas-config.json
        const absCustom = path.resolve("E:/custom-reports-abs");
        fs.writeFileSync(cfgPath, JSON.stringify({
          schema: "cdas.config.v1",
          memory_dir: "E:\\dummy-mem",
          reports_dir: absCustom,
        }), "utf8");
        const mcpAbs = resolveReportsDir({ reports_dir: absCustom }, testRoot).dir;
        const pyAbsRun = spawnSync("python", [
          viewerScript,
          "--print-reports-dir",
          "--config",
          cfgPath,
          "--root",
          testRoot,
        ], { encoding: "utf8" });
        expect(pyAbsRun.status).toBe(0);
        expect(path.resolve(pyAbsRun.stdout.trim())).toBe(mcpAbs);

        // Case 4: CLI --report-dir override wins over config
        const overrideDir = path.resolve("E:/override-dir");
        const pyOverrideRun = spawnSync("python", [
          viewerScript,
          "--print-reports-dir",
          "--report-dir",
          overrideDir,
          "--config",
          cfgPath,
          "--root",
          testRoot,
        ], { encoding: "utf8" });
        expect(pyOverrideRun.status).toBe(0);
        expect(path.resolve(pyOverrideRun.stdout.trim())).toBe(overrideDir);
      } finally {
        if (fs.existsSync(cfgPath)) fs.unlinkSync(cfgPath);
        if (fs.existsSync(tempCfgDir)) fs.rmdirSync(tempCfgDir);
      }
    });

    it("fails closed with CONFIG_INVALID_REPORTS_DIR and parity between Python and TypeScript for invalid cases", () => {
      const viewerScript = resolveViewerScriptPath();
      const testRoot = path.resolve(testTempPath(import.meta.url, "gemini-test-root"));
      const tempCfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "cdas-cfg-invalid-"));
      const cfgPath = path.join(tempCfgDir, "cdas-config.json");

      const invalidCases: Array<{ name: string; val: unknown }> = [
        { name: "number 123", val: 123 },
        { name: "empty string", val: "" },
        { name: "relative outside root", val: "../outside" },
        { name: "NUL byte", val: "reports\0invalid" },
      ];

      try {
        for (const c of invalidCases) {
          // TypeScript check
          expect(() => resolveReportsDir({ reports_dir: c.val }, testRoot)).toThrowError(
            /CONFIG_INVALID_REPORTS_DIR/,
          );

          // Python check
          fs.writeFileSync(
            cfgPath,
            JSON.stringify({
              schema: "cdas.config.v1",
              memory_dir: "E:\\dummy-mem",
              reports_dir: c.val,
            }),
            "utf8",
          );

          const pyRun = spawnSync(
            "python",
            [viewerScript, "--print-reports-dir", "--config", cfgPath, "--root", testRoot],
            { encoding: "utf8" },
          );
          expect(pyRun.status).not.toBe(0);
          expect(pyRun.stderr).toContain("CONFIG_INVALID_REPORTS_DIR");
        }

        // Parity on outside-root absolute path: Decision D7 explicitly allows absolute paths.
        // Both TS and Python accept it and agree.
        const outsideAbs = path.resolve("E:/outside-allowed-abs");
        const tsRes = resolveReportsDir({ reports_dir: outsideAbs }, testRoot).dir;
        fs.writeFileSync(
          cfgPath,
          JSON.stringify({
            schema: "cdas.config.v1",
            memory_dir: "E:\\dummy-mem",
            reports_dir: outsideAbs,
          }),
          "utf8",
        );
        const pyAbs = spawnSync(
          "python",
          [viewerScript, "--print-reports-dir", "--config", cfgPath, "--root", testRoot],
          { encoding: "utf8" },
        );
        expect(pyAbs.status).toBe(0);
        expect(path.resolve(pyAbs.stdout.trim())).toBe(tsRes);
      } finally {
        if (fs.existsSync(cfgPath)) fs.unlinkSync(cfgPath);
        if (fs.existsSync(tempCfgDir)) fs.rmdirSync(tempCfgDir);
      }
    });
  });

  describe("Requirement 7.7: Receipt capture in report", () => {
    it("formats 'receipt: none' when no receipt is present", () => {
      expect(formatReportReceiptSection()).toBe("receipt: none\n");
      expect(formatReportReceiptSection([])).toBe("receipt: none\n");
      expect(formatReportReceiptSection(null)).toBe("receipt: none\n");
    });

    it("formats existing receipt details faithfully without modification", () => {
      const receipt: ReportCapturedReceipt = {
        receipt_id: "S11-0123456789abcdef01234567",
        source_mode: "GIT",
        source_digest: "a".repeat(64),
        review_sha256: "b".repeat(64),
        scanners: [
          {
            record_sha256: "c".repeat(64),
            target_revision: "v1.0.0",
          },
        ],
      };
      const section = formatReportReceiptSection([receipt]);
      expect(section).toContain("receipt_id: S11-0123456789abcdef01234567");
      expect(section).toContain("source_mode: GIT");
      expect(section).toContain(`source_digest: ${"a".repeat(64)}`);
      expect(section).toContain(`review_sha256: ${"b".repeat(64)}`);
      expect(section).toContain(`record_sha256: ${"c".repeat(64)}`);
      expect(section).toContain("target_revision: v1.0.0");
    });

    it("ensures report digest is identical with and without receipt section", () => {
      const baseReport = "CDAS CODE REVIEW REPORT: test-sample\nTotal Files: 42\nFindings: 0\n";
      const receipt: ReportCapturedReceipt = {
        receipt_id: "S11-999999999999999999999999",
        source_mode: "LOCAL_SNAPSHOT",
        source_digest: "d".repeat(64),
        review_sha256: "e".repeat(64),
      };

      const reportWithNone = `${baseReport}\n${formatReportReceiptSection([])}`;
      const reportWithReceipt = `${baseReport}\n${formatReportReceiptSection([receipt])}`;

      const digestPlain = computeReportDigest(baseReport);
      const digestWithNone = computeReportDigest(reportWithNone);
      const digestWithReceipt = computeReportDigest(reportWithReceipt);

      expect(digestWithNone).toBe(digestPlain);
      expect(digestWithReceipt).toBe(digestPlain);
    });
  });
});
