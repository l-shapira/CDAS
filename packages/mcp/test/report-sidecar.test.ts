import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildReport, buildReportParts, type StoredResult } from "../src/report-builder.js";
import { pathOrigin, sourceStem } from "../src/report-origin.js";
import { discoverReportFiles, parseCdasReport } from "../src/report-viewer.js";
import { writeReportSidecar } from "../src/reports.js";
import { TOOL_NAMES } from "../src/status.js";

const base = join(tmpdir(), "report-sidecar-test");
const rec = (tool: string, value: unknown): StoredResult => ({ tool, args: { root: "E:/x" }, isError: false, ms: 5, text: JSON.stringify(value), run_id: "r1", build_id: "b1" });
const sha = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");
const NOW = "2026-01-01T00:00:00.000Z";
const parts = (stored: StoredResult[], failed?: string[]) => buildReportParts("proj", "E:/x", stored, NOW, [], { runId: "r1", buildId: "b1", ...(failed ? { failedSidecars: failed } : {}) });

describe("compact location rendering", () => {
  it("prints an exact path/line/column(/symbol) object on one line and any other object key by key", () => {
    const p = parts([rec("cdas_get_context", {
      where: { path: "src/a.cs", line: 3, column: 4, symbol: "Foo" },
      plain: { path: "src/b.cs", line: 7, column: 1, symbol: null },
      richer: { path: "src/c.cs", line: 9, column: 2, end_line: 12 },
    })]);
    const side = p.sidecars.find((s) => s.tool === "cdas_get_context")!.text;
    expect(side).toContain("where: src/a.cs:3:4 [symbol=Foo]");
    expect(side).toContain("plain: src/b.cs:7:1\n");
    expect(side).not.toContain("plain: src/b.cs:7:1 [symbol");
    expect(side).toMatch(/richer:\n\s+path: src\/c\.cs\n\s+line: 9\n\s+column: 2\n\s+end_line: 12/);
  });
});

describe("sidecar index", () => {
  it("publishes the complete DEDE discovery cache as a report artifact", () => {
    const data = { schema: "cdas.cdas_report_dede_evidence.v1", profile: { projects: [{ id: "project-a" }] }, environment_discovery: { units: [{ id: "unit-a" }] } };
    const p = buildReportParts("proj", "E:/x", [rec("cdas_inventory", {})], NOW, [], { runId: "r1", buildId: "b1", dedeDiscoveryEvidence: data });
    const side = p.sidecars.find((s) => s.tool === "DEDE Discovery Evidence")!;
    expect(side.file).toBe("cdas-report-proj.details/dede-discovery.json");
    expect(side.header).toBeNull();
    expect(JSON.parse(side.text)).toEqual(data);
    expect(side.sha256).toBe(sha(side.text));
    expect(p.main).toContain(`DEDE Discovery Evidence: ${side.file} (SHA-256 ${side.sha256}).`);
    const failed = buildReportParts("proj", "E:/x", [rec("cdas_inventory", {})], NOW, [], { runId: "r1", buildId: "b1", dedeDiscoveryEvidence: data, failedSidecars: ["DEDE Discovery Evidence"] });
    expect(failed.main).toContain(JSON.stringify(data, null, 2));
  });

  it("keeps the #### header block, names the sidecar, and states lines, bytes and a hash that matches the sidecar body", () => {
    const p = parts([rec("cdas_get_context", { digest: "abc", items: [1, 2, 3] })]);
    const s = p.sidecars[0]!;
    expect(s.file).toBe("cdas-report-proj.details/cdas_get_context.txt");
    const body = s.text.slice(s.header.length + 1, -1);
    expect(s.sha256).toBe(sha(body));
    expect(s.header).toBe(`# sha256 ${s.sha256}`);
    const block = new RegExp(`^#{20,}\\ncdas_get_context   args=.*\\n#{20,}\\nsidecar: ${s.file.replace(/[.]/g, "\\.")}\\nlines: \\d+   bytes: ${Buffer.byteLength(body, "utf8")}\\nsha256: ${s.sha256}\\n`, "m");
    expect(p.main).toMatch(block);
    expect(p.main).not.toContain("digest: abc"); // the full result is not repeated in the main report
    expect(buildReport("proj", "E:/x", [rec("cdas_get_context", { digest: "abc", items: [1, 2, 3] })], NOW, [], { runId: "r1", buildId: "b1" })).toBe(p.main);
  });

  it("a byte-identical result becomes a one-line pointer to the earlier tool's sidecar", () => {
    const [first, second] = ["cdas_get_context", "cdas_get_attack_graph"].sort((a, b) => TOOL_NAMES.indexOf(a as never) - TOOL_NAMES.indexOf(b as never)) as [string, string];
    const same = { note: "same", n: 1 };
    const p = parts([rec(first, same), rec(second, same)]);
    const a = p.sidecars.find((s) => s.tool === first)!;
    const b = p.sidecars.find((s) => s.tool === second)!;
    expect(b.sha256).toBe(a.sha256);
    expect(b.text).toBe(`# sha256 ${a.sha256} identical-to ${first}\nidentical to ${first} sidecar (sha256 ${a.sha256})\n`);
    expect(a.text).toContain("note: same");
    expect(p.main).toContain(`identical to ${first} (same sha256)`);
  });

  it("a sidecar that could not be written is announced and its full result is printed in the main report", () => {
    const p = parts([rec("cdas_get_context", { digest: "abc" })], ["cdas_get_context"]);
    expect(p.main).toContain("sidecar: NOT WRITTEN");
    expect(p.main).toContain("digest: abc");
  });

  const flow = (id: string, path: string, line: number, category = "sql") => ({
    flow_id: id, sink: { category, callee: "Exec", location: { path, line, column: 1 } }, origin_class: "production", envelope: { status: "OK" },
    origins: [{ kind: "http", reachability: "REACHABLE", guard: { verdict: "NONE" }, hops: 1, detail: "d" }],
  });
  const dataflowMain = (flows: unknown[]) => parts([rec("cdas_trace_dataflow", { dataflow: { flows } })]);

  it("the dataflow section counts every group and lists only the production flows, one line each", () => {
    const p = dataflowMain([
      flow("f1", "packages/a/src/x.ts", 1), flow("f2", "packages/a/src/y.ts", 2, "path"),
      flow("f3", "packages/a/dist/x.js", 10), flow("f4", "packages/a/dist/x.js", 11), flow("f5", "packages/a/dist/z.js", 5),
      flow("f6", "fixtures/s/app.ts", 3), flow("f7", "packages/a/test/x.test.ts", 4),
    ]);
    expect(p.main).toContain("7 flow(s). By path origin: production=2, compiled-output=3, fixture=1, test=1.");
    expect(p.main).toContain("compiled-output: 3 flow(s) in 2 file(s); 2 of them are in a file whose src/ twin also has flows.");
    expect(p.main).toContain("fixture: 1 flow(s) in 1 file(s).");
    expect(p.main).toContain("Production flows (2), one per line");
    expect(p.main).toContain("f1  sql Exec at packages/a/src/x.ts:1:1  [production; envelope OK]  origins: http/REACHABLE/guard=NONE");
    // compiled-output, fixture and test flows are not listed in the main report, but all of them are in the sidecar
    for (const id of ["f3", "f4", "f5", "f6", "f7"]) {
      expect(p.main).not.toMatch(new RegExp(`^\\s+${id}  `, "m"));
      expect(p.sidecars[0]!.text).toContain(`flow_id: ${id}`);
    }
  });

  it("a flow with no sink path is listed, never counted away", () => {
    const f = { flow_id: "nf", sink: { category: "sql", callee: "Exec" }, origin_class: "production" };
    const p = dataflowMain([f]);
    expect(p.main).toContain("By path origin: other=1.");
    expect(p.main).toMatch(/^\s+nf  sql Exec at \(no location\)/m);
  });
});

describe("pathOrigin", () => {
  it.each([
    ["packages/x/dist/a.js", "compiled-output"], ["dist/a.js", "compiled-output"], ["packages\\x\\dist\\a.js", "compiled-output"],
    ["fixtures/stage4/app/a.ts", "fixture"], ["packages/x/fixtures/a.ts", "fixture"], ["fixtures/s/dist/a.js", "compiled-output"],
    ["packages/x/test/a.ts", "test"], ["src/a.test.ts", "test"], ["src/__tests__/a.ts", "test"],
    ["packages/x/src/a.ts", "production"], ["src/distribution/a.ts", "production"], ["", "other"], [undefined, "other"],
  ])("%s is %s", (p, want) => { expect(pathOrigin(p)).toBe(want); });

  it("sourceStem maps a compiled file to its source file's stem", () => {
    expect(sourceStem("packages/x/dist/a.js")).toBe("packages/x/src/a");
    expect(sourceStem("packages/x/src/a.ts")).toBe("packages/x/src/a");
  });
});

describe("writeReportSidecar", () => {
  const cfgFor = (dir: string) => ({ reports_dir: dir });
  it("writes the file, leaves an unchanged one alone, rewrites a changed one, and refuses paths that leave the folder", () => {
    mkdirSync(base, { recursive: true });
    const dir = mkdtempSync(join(base, "t-"));
    try {
      const header = "# sha256 aaa";
      const rel = "cdas-report-proj.details/cdas_x.txt";
      expect(writeReportSidecar(rel, header, `${header}\nbody\n`, { config: cfgFor(dir) })).toBe("WRITTEN");
      expect(readFileSync(join(dir, rel), "utf8")).toBe(`${header}\nbody\n`);
      // Same header: not rewritten (the file is changed behind its back and must stay as it is).
      writeFileSync(join(dir, rel), `${header}\nTOUCHED\n`, "utf8");
      expect(writeReportSidecar(rel, header, `${header}\nbody\n`, { config: cfgFor(dir) })).toBe("UNCHANGED");
      expect(readFileSync(join(dir, rel), "utf8")).toContain("TOUCHED");
      expect(writeReportSidecar(rel, "# sha256 bbb", "# sha256 bbb\nnew\n", { config: cfgFor(dir) })).toBe("WRITTEN");
      expect(readFileSync(join(dir, rel), "utf8")).toBe("# sha256 bbb\nnew\n");
      expect(() => writeReportSidecar("../evil.txt", header, `${header}\nx\n`, { config: cfgFor(dir) })).toThrow(/refused/);
      expect(() => writeReportSidecar(join(dir, "abs.txt"), header, `${header}\nx\n`, { config: cfgFor(dir) })).toThrow(/refused/);
      expect(() => writeReportSidecar(rel, header, "no header here\n", { config: cfgFor(dir) })).toThrow(/header/);
      expect(existsSync(join(dir, "..", "evil.txt"))).toBe(false);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("report viewer with sidecars", () => {
  it("discoverReportFiles does not list the details folder or the sidecar files as reports", () => {
    mkdirSync(base, { recursive: true });
    const dir = mkdtempSync(join(base, "d-"));
    try {
      writeFileSync(join(dir, "cdas-report-proj.txt"), "x", "utf8");
      writeReportSidecar("cdas-report-proj.details/cdas_x.txt", "# sha256 a", "# sha256 a\nx\n", { config: cfgFor(dir) });
      expect(discoverReportFiles({ reportDir: dir }).map((f) => f.split(/[\\/]/).pop())).toEqual(["cdas-report-proj.txt"]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
    function cfgFor(d: string) { return { reports_dir: d }; }
  });

  it("finds the source-located count and the full-results tool names in the current layout", () => {
    const p = parts([rec("cdas_get_context", { digest: "abc" })]);
    const sum = parseCdasReport("E:/x/cdas-report-proj.txt", p.main);
    expect(sum.section6_tools).toEqual(["cdas_get_context"]);
    expect(sum.unique_findings).toBe("0");
  });
});
