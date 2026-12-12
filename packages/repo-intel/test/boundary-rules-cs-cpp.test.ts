import { describe, expect, it } from "vitest";
import { runBoundaryRules, runCppAnalysis } from "../src/index.js";
import { fixtureRepo } from "./fixtures.js";

const CS = `using System;
using System.Runtime.InteropServices;
public static class Codec
{
    public static int Decode(byte[] input, int n, int off, int len, IntPtr dst)
    {
        Span<byte> tmp = stackalloc byte[n];
        Span<byte> fixedTmp = stackalloc byte[16 * 4];
        Span<byte> init = stackalloc byte[] { 1, 2, 3 };
        var part = input.AsSpan().Slice(off, len);
        var head = input.AsSpan().Slice(0, 4);
        Marshal.Copy(input, 0, dst, len);
        unsafe
        {
            fixed (byte* p = input) { return p[off] + tmp.Length + fixedTmp.Length + init.Length + part.Length + head.Length; }
        }
    }
}
`;

describe("Stage 9c static boundary rules (C# via the Roslyn helper)", () => {
  const root = fixtureRepo({
    "docs/requirements.md": "# requirements\n",
    "src/Codec/Codec.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><AllowUnsafeBlocks>true</AllowUnsafeBlocks></PropertyGroup></Project>`,
    "src/Codec/Codec.cs": CS,
  });
  const { report } = runBoundaryRules(root);
  const line = (needle: string): number => CS.split("\n").findIndex((l) => l.includes(needle)) + 1;
  const at = (needle: string) => report.findings.filter((f) => f.language === "csharp" && f.location.line === line(needle)).map((f) => [f.rule_id, f.status]);

  it("non-constant stackalloc and slice bounds are UNRESOLVED; constant ones are silent", () => {
    expect(at("stackalloc byte[n]")).toEqual([["CDAS-CS-BUFFER-STACKALLOC", "UNRESOLVED"]]);
    expect(at("stackalloc byte[16 * 4]")).toEqual([]);
    expect(at("stackalloc byte[] {")).toEqual([]);
    expect(at("Slice(off, len)")).toEqual([["CDAS-CS-BUFFER-SLICE", "UNRESOLVED"]]);
    expect(at("Slice(0, 4)")).toEqual([]);
  });

  it("Marshal.Copy is UNRESOLVED; unsafe and fixed are OUTSIDE_CAPABILITY; never STATICALLY_CONFIRMED", () => {
    expect(at("Marshal.Copy")).toEqual([["CDAS-CS-BUFFER-MARSHAL-COPY", "UNRESOLVED"]]);
    expect(at("        unsafe")).toEqual([["CDAS-CS-BUFFER-UNSAFE", "OUTSIDE_CAPABILITY"]]);
    expect(at("fixed (byte* p")).toEqual([["CDAS-CS-BUFFER-UNSAFE", "OUTSIDE_CAPABILITY"]]);
    expect(report.findings.filter((f) => f.language === "csharp" && f.status === "STATICALLY_CONFIRMED")).toEqual([]);
    const sa = report.rule_summary.find((r) => r.rule_id === "CDAS-CS-BUFFER-STACKALLOC")!;
    expect([sa.evaluated, sa.unresolved]).toEqual([3, 1]);
    expect(report.analyses.find((a) => a.analysis_id === "csharp.boundary.buffer")?.status).toBe("PARTIAL");
  });
});

describe("Stage 9c static boundary rules (C++ consumed from Stage 5B)", async () => {
  // The Stage 5B request-derived case (cpp-analysis.test.ts): line 9 direct alias, lines 10-11 via an unresolved call.
  const CPP = [
    "#include <httplib.h>",
    "#include <cstring>",
    "void run(httplib::Server& svr) {",
    '  svr.Get("/x", [](const httplib::Request& req, httplib::Response& res) {',
    "    char b[8]; char c[8]; char d[8];",
    "    const char* direct = req.path;",
    "    const char* viaCall = transform(req);",
    "    const char* again = viaCall;",
    "    strcpy(b, direct);",
    "    strcpy(c, viaCall);",
    "    strcpy(d, again);",
    "  });",
    "}",
  ].join("\n");
  const root = fixtureRepo({ "docs/requirements.md": "# requirements\n", "src/a.cpp": CPP });
  const cpp = (await runCppAnalysis(root)).analysis;
  const { report } = runBoundaryRules(root, {}, cpp);
  const without = runBoundaryRules(root).report;

  it("maps 5B memory/bounds observations and rules without re-analysing", () => {
    const mem = cpp.observations.filter((o) => o.category === "memory-safety" || o.category === "bounds-integer");
    const derived = mem.filter((o) => o.request_derived.length > 0);
    expect(derived.length, "the fixture must have request-derived memory observations").toBeGreaterThan(0);
    const byLine = report.findings.filter((f) => f.rule_id === "CDAS-CPP-BUFFER-API" && f.construct.startsWith("strcpy")).map((f) => [f.location.line, f.status]);
    expect(byLine).toEqual([[9, "STATICALLY_CONFIRMED"], [10, "UNRESOLVED"], [11, "UNRESOLVED"]]);
    const api = report.findings.filter((f) => f.rule_id === "CDAS-CPP-BUFFER-API");
    expect(api.filter((f) => f.status === "STATICALLY_CONFIRMED")).toHaveLength(derived.length);
    expect(api.length).toBe(mem.filter((o) => o.request_derived.length > 0 || o.request_related.length > 0 || o.size_arithmetic).length);
    for (const f of api) expect(f.message).toMatch(/Stage 5B observation /);
    const rules = report.findings.filter((f) => f.rule_id === "CDAS-CPP-GETS-CALL" || f.rule_id === "CDAS-CPP-STRCPY-LITERAL-OVERFLOW");
    expect(rules).toHaveLength(cpp.rules.length);
    expect(report.analyses.find((a) => a.analysis_id === "cpp.boundary.buffer")?.reason).toMatch(/^consumed from Stage 5B/);
  });

  it("without a 5B analysis the C++ gap is explicit, never silent", () => {
    expect(without.findings.filter((f) => f.language === "cpp")).toEqual([]);
    expect(without.analyses.find((a) => a.analysis_id === "cpp.boundary.buffer")).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 5B" });
  });

  it("a 5B analysis of another subject is refused", () => {
    const other = fixtureRepo({ "docs/requirements.md": "# other\n", "src/a.cpp": "int main() { return 0; }\n" });
    expect(() => runBoundaryRules(other, {}, cpp)).toThrow(/bound to subject/);
  });
});
