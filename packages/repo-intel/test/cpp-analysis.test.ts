import { describe, expect, it } from "vitest";
import { CATALOG_VERSION, CATEGORIES, CLASS_PATTERNS, FRAMEWORKS, ROUTE_PATTERNS, analyzeCppSources, cppRulesHash, loadCppParser, runCppAnalysis, type CppAnalysis, type CppSourceFile } from "../src/index.js";
import { repoOf5b } from "./fixtures.js";

const meta = { frameworks: [] as string[], flags: [], inherited: [], unparsed_native_units: [] };
const binding = { subject_hash: "0".repeat(64), binding_hash: "1".repeat(64) };
async function snippet(files: Record<string, string>, frameworks: string[] = []): Promise<CppAnalysis> {
  const l = await loadCppParser();
  if (!l.ok) throw new Error(l.reason);
  const src: CppSourceFile[] = Object.entries(files).map(([path, text]) => ({ path, text, origin_class: "production", language_basis: "cpp-extension" }));
  return analyzeCppSources({ files: src, parser: l.parser, parser_unavailable_reason: null, metadata: { ...meta, frameworks }, binding, tool: "t", max_file_bytes: 1 << 20 });
}

describe("Stage 5B: parser identity and vocabulary", () => {
  it("loads the hash-locked grammar and runtime and reports their identity", async () => {
    const l = await loadCppParser();
    expect(l.ok).toBe(true);
    if (!l.ok) return;
    expect(l.parser.identity.grammar).toMatchObject({ name: "tree-sitter-cpp", version: "0.23.4", abi: 14 });
    expect(l.parser.identity.runtime).toMatchObject({ name: "web-tree-sitter", version: "0.27.1" });
  });
  it("route/class patterns only name catalog C++ frameworks", () => {
    const ids = new Set(FRAMEWORKS.filter((f) => f.language === "cpp").map((f) => f.id));
    for (const p of ROUTE_PATTERNS) expect(ids.has(p.framework), p.id).toBe(true);
    for (const p of CLASS_PATTERNS) expect(ids.has(p.framework), p.id).toBe(true);
    expect(cppRulesHash()).toMatch(/^[0-9a-f]{64}$/);
    expect(CATEGORIES.length).toBe(10);
  });
  it("an unavailable parser is NOT_PERFORMED with the reason, never an empty result", () => {
    const a = analyzeCppSources({
      files: [{ path: "a.cpp", text: "int x;", origin_class: "production", language_basis: "cpp-extension" }], parser: null, parser_unavailable_reason: "hash mismatch (test)",
      metadata: meta, binding, tool: "t", max_file_bytes: 1000,
    });
    expect(a.files[0]).toMatchObject({ status: "NOT_PARSED", reason: "hash mismatch (test)" });
    expect(a.analyses.find((x) => x.analysis_id === "cpp.syntax.parse")).toMatchObject({ status: "NOT_PERFORMED" });
    expect(a.cdas.parser).toBeNull();
    expect(a.gate.clean).toBe(false);
  });
});

describe("Stage 5B: fixture cpp-service", async () => {
  const r = await runCppAnalysis(repoOf5b("cpp-service"));
  const a = r.analysis;
  const route = (p: string) => a.routes.find((x) => x.path === p)!;

  it("is read-only, syntax-only and records parser identity", () => {
    expect(a.mode).toBe("SYNTAX_ONLY");
    expect(a.cdas.stage).toBe("5B");
    expect(a.cdas.parser!.grammar.name).toBe("tree-sitter-cpp");
    expect(a.cdas.catalog_version).toBe(CATALOG_VERSION);
  });

  it("recognizes macro and method registrations with corroboration, method, path and handler", () => {
    expect(route("/pay")).toMatchObject({ framework: "crow", method: "POST", status: "CLASSIFIED", handler: { kind: "inline" } });
    expect(route("/pay").corroboration[0]).toMatch(/^include:/);
    expect(route("/health")).toMatchObject({ method: null, status: "CLASSIFIED" });
    expect(route("/items")).toMatchObject({ framework: "cpp-httplib", method: "GET", status: "CLASSIFIED" });
    expect(route("/echo")).toMatchObject({ method: "POST", handler: { kind: "function", name: "handle_echo" } });
    expect(route("/echo").handler.location!.line).toBeGreaterThan(0);
  });

  it("keeps unresolved registrations INCONCLUSIVE: dynamic path, conditional block, repository macro wrapper, custom registrar", () => {
    const dyn = a.routes.find((x) => x.path === null)!;
    expect(dyn.status).toBe("INCONCLUSIVE");
    expect(dyn.reasons.join(" ")).toMatch(/not a string literal/);
    expect(route("/admin")).toMatchObject({ status: "INCONCLUSIVE" });
    expect(route("/admin").reasons.join(" ")).toMatch(/conditional-compilation/);
    const custom = a.custom_registrations.map((c) => c.path);
    expect(custom).toContain("/custom");
    expect(custom).toContain("/wrapped");
    expect(a.routes.some((x) => x.path === "/custom" || x.path === "/wrapped")).toBe(false);
    expect(a.analyses.find((x) => x.analysis_id === "cpp.macros")!.status).toBe("INCONCLUSIVE");
    expect(a.analyses.find((x) => x.analysis_id === "cpp.conditional-compilation")!.status).toBe("INCONCLUSIVE");
  });

  it("reports risky APIs as observations with call site, API, arguments and evidence basis", () => {
    const o = a.observations.filter((x) => x.location.path === "src/defects.cpp");
    const strcpyAt = (n: number) => o.find((x) => x.api === "strcpy" && x.location.line === n)!;
    expect(strcpyAt(8)).toMatchObject({ kind: "UNBOUNDED_COPY", category: "memory-safety", status: "OBSERVATION", evidence_basis: "NAME_BASED_STATIC", function: "overflow_literal" });
    expect(strcpyAt(8).arguments.map((x) => x.form)).toEqual(["identifier", "string-literal"]);
    expect(o.find((x) => x.api === "malloc")).toMatchObject({ kind: "ARITHMETIC_BEFORE_ALLOCATION", size_arithmetic: true, category: "bounds-integer" });
    expect(o.find((x) => x.api === "new[]")).toMatchObject({ size_arithmetic: true });
    expect(o.find((x) => x.kind === "NON_LITERAL_FORMAT")).toMatchObject({ api: "printf" });
    expect(o.filter((x) => x.api === "printf").length).toBe(1);
    expect(o.find((x) => x.api === "fopen")!.detail).toMatch(/release call.*absent/);
    expect(o.find((x) => x.api === ".detach")).toMatchObject({ category: "concurrency", evidence_basis: "NAME_BASED_STATIC" });
    expect(o.find((x) => x.api === "reinterpret_cast")).toMatchObject({ category: "undefined-behavior" });
  });

  it("rules flag gets and strcpy overflow as FAIL on name match; unresolvable sizes remain INCONCLUSIVE", () => {
    expect(a.rules.filter((x) => x.origin_class === "production").map((x) => `${x.rule_id}@${x.location.line}:${x.status}`).sort()).toEqual([
      "CDAS-CPP-GETS-CALL@22:FAIL", "CDAS-CPP-STRCPY-LITERAL-OVERFLOW@17:INCONCLUSIVE", "CDAS-CPP-STRCPY-LITERAL-OVERFLOW@8:FAIL",
    ]);
    expect(a.rules.find((x) => x.rule_id === "CDAS-CPP-GETS-CALL")!.message).toMatch(/the C library function cannot bound its read/);
    expect(a.rules.find((x) => x.location.line === 8 && x.location.path === "src/defects.cpp")!.message).toMatch(/computed copy of \d+ bytes.*an overflow when the call is the C library strcpy/);
    expect(a.rules.some((x) => x.location.path === "src/defects.cpp" && x.location.line === 13)).toBe(false);
    expect(JSON.stringify(a)).not.toMatch(/"PASS"/);
  });

  it("test sources are analysed, labelled and never counted as production blockers", () => {
    const t = a.rules.find((x) => x.location.path === "tests/test_defects.cpp")!;
    expect(t).toMatchObject({ status: "FAIL", origin_class: "test" });
    expect(a.gate.blockers.some((b) => b.includes("tests/test_defects.cpp"))).toBe(false);
  });

  it("links request-derived arguments to the handler parameter through local aliases", () => {
    const o = a.observations.find((x) => x.api === "strcpy" && x.location.path === "src/crow_routes.cpp")!;
    // the argument is body.c_str(): a call on a direct alias, so it is a request-related candidate, not established flow
    expect(o.request_derived).toEqual([]);
    expect(o.request_related).toEqual([1]);
    expect(o.path.map((s) => s.role)).toEqual(["source", "transform", "sink"]);
    expect(o.path.at(-1)!.note).toMatch(/request-related candidate/);
    expect(o.path[0]!.note).toMatch(/handler parameter 'req'/);
    const m = a.observations.find((x) => x.api === "malloc" && x.location.path === "src/httplib_routes.cpp")!;
    expect(m.request_derived).toEqual([]);
    expect(m.request_related).toEqual([0]);
    expect(m.path.length).toBe(4);
    expect(a.observations.filter((x) => x.location.path === "src/defects.cpp").every((x) => x.request_derived.length === 0 && x.request_related.length === 0)).toBe(true);
  });

  it("finds native boundaries and keeps parse errors visible", () => {
    const kinds = a.boundaries.map((b) => `${b.kind}:${b.name}`).sort();
    expect(kinds).toEqual(expect.arrayContaining(["EXTERN_C:add_numbers", "EXTERN_C:process_buffer", "JNI:Java_com_example_Native_compute", "NODE_ADDON:NAPI_MODULE"]));
    expect(a.files.find((x) => x.path === "src/native.cpp")!.status).toBe("PARSED_WITH_ERRORS");
    expect(a.analyses.find((x) => x.analysis_id === "cpp.syntax.parse")!.status).toBe("PARTIAL");
    expect(a.gate.blockers.some((b) => b.startsWith("PARSE_INCOMPLETE:src/native.cpp"))).toBe(true);
  });

  it("states category coverage and later-stage obligations; the gate fails closed", () => {
    expect(a.categories.map((c) => c.id).sort()).toEqual(CATEGORIES.map((c) => c.id).sort());
    expect(a.categories.find((c) => c.id === "object-lifetimes")!.status).toBe("NOT_PERFORMED");
    expect(a.categories.find((c) => c.id === "memory-safety")!.not_performed.length).toBeGreaterThan(0);
    const st = (id: string) => a.analyses.find((x) => x.analysis_id === id)!;
    for (const id of ["cpp.clang-ast", "cpp.codeql", "cpp.preprocessing", "cpp.sanitizers-fuzzing", "cpp.native-dependencies", "cpp.dataflow.interprocedural", "cpp.values"]) expect(st(id).status).toBe("NOT_PERFORMED");
    expect(st("cpp.compile-metadata").status).toBe("INCONCLUSIVE");
    expect(a.build_flags.map((x) => x.flag).join(" ")).toMatch(/fno-stack-protector/);
    expect(a.gate.clean).toBe(false);
  });

  it("is deterministic", async () => {
    const r2 = await runCppAnalysis(repoOf5b("cpp-service"));
    const strip = (x: CppAnalysis) => JSON.stringify({ ...x, binding: null });
    expect(strip(r2.analysis)).toBe(strip(a));
  });
});

describe("Stage 5B: syntax cases", () => {
  it("an uncorroborated generic name is not a route; a corroborated one with a variable path is INCONCLUSIVE", async () => {
    const a = await snippet({ "a.cpp": `void f(Map& m, Server& s, const char* p) { m.Get("key"); s.Get(p, handler); }\n` });
    expect(a.routes).toEqual([]);
    const b = await snippet({ "a.cpp": `#include <httplib.h>\nvoid f(httplib::Server& s, const char* p) { s.Get(p, handler); }\n` });
    expect(b.routes[0]).toMatchObject({ status: "INCONCLUSIVE", path: null });
  });
  it("build metadata alone corroborates the framework", async () => {
    const a = await snippet({ "a.cpp": `void f(Server& s) { s.Get("/x", [](auto& req, auto& res) {}); }\n` }, ["cpp-httplib"]);
    expect(a.routes[0]).toMatchObject({ status: "CLASSIFIED", corroboration: ["build-metadata:cpp-httplib"] });
  });
  it("strcpy literal overflow needs a unique local char array, a decoded literal and <cstring>", async () => {
    const base = (body: string, inc = "#include <cstring>\n") => snippet({ "a.cpp": `${inc}void f() { ${body} }\n` });
    expect((await base(`char b[4]; strcpy(b, "abcd");`)).rules[0]).toMatchObject({ status: "FAIL", message: expect.stringMatching(/computed copy of 5 bytes.*of 4 bytes.*an overflow when the call is the C library strcpy/) });
    expect((await base(`char b[5]; strcpy(b, "abcd");`)).rules).toEqual([]);
    expect((await base(`char b[4]; strcpy(b, "ab\\x41");`)).rules).toEqual([]);
    expect((await base(`char b[4]; strcpy(b, "a\\u00e9");`)).rules[0]).toMatchObject({ status: "INCONCLUSIVE" });
    expect((await base(`char b[4]; strcpy(b, "abcd");`, "")).rules[0]).toMatchObject({ status: "FAIL", message: expect.stringMatching(/neither <string\.h> nor <cstring> is included/) });
    expect((await base(`int n = 4; char b[n]; strcpy(b, "abcd");`)).rules[0]).toMatchObject({ status: "INCONCLUSIVE" });
    expect((await base(`char b[4]; { char b[64]; } strcpy(b, "abcd");`)).rules[0]).toMatchObject({ status: "INCONCLUSIVE" });
  });
  it("gets is an observation and rule FAILs on name match, even in the plain case", async () => {
    const a = await snippet({ "a.cpp": "#include <cstdio>\nvoid f() { char l[8]; gets(l); }\n" });
    expect(a.observations.find((o) => o.api === "gets")).toBeDefined();
    expect(a.rules.filter((x) => x.rule_id === "CDAS-CPP-GETS-CALL")).toMatchObject([{ status: "FAIL", evidence_basis: "NAME_BASED_STATIC" }]);
    expect(a.gate.clean).toBe(false);
  });
  it("incomplete production parsing is an explicit gate blocker; test-source parse errors do not gate", async () => {
    const a = await snippet({ "bad.cpp": "int f( { char b[4]; strcpy(b, \"abcd\";\n", "ok.cpp": "int g() { return 1; }\n" });
    expect(a.files.find((f) => f.path === "bad.cpp")!.status).toBe("PARSED_WITH_ERRORS");
    expect(a.gate.clean).toBe(false);
    expect(a.gate.blockers.filter((b) => b.startsWith("PARSE_INCOMPLETE:"))).toHaveLength(1);
    const l = await loadCppParser();
    if (!l.ok) throw new Error(l.reason);
    const t = analyzeCppSources({
      files: [{ path: "t/bad.cpp", text: "int f( {\n", origin_class: "test", language_basis: "cpp-extension" }], parser: l.parser, parser_unavailable_reason: null,
      metadata: meta, binding, tool: "t", max_file_bytes: 1 << 20,
    });
    expect(t.gate.blockers.some((b) => b.startsWith("PARSE_INCOMPLETE:"))).toBe(false);
    const big = analyzeCppSources({
      files: [{ path: "big.cpp", text: "int x;\n".repeat(10), origin_class: "production", language_basis: "cpp-extension" }], parser: l.parser, parser_unavailable_reason: null,
      metadata: meta, binding, tool: "t", max_file_bytes: 10,
    });
    expect(big.files[0]!.status).toBe("NOT_PARSED");
    expect(big.gate.blockers.some((b) => b.startsWith("PARSE_INCOMPLETE:big.cpp"))).toBe(true);
  });
  it("strcpy byte length must be established: non-ASCII, raw strings and prefixes are INCONCLUSIVE", async () => {
    const base = (body: string) => snippet({ "a.cpp": `#include <cstring>\nvoid f() { ${body} }\n` });
    const st = async (body: string) => (await base(body)).rules.map((r) => r.status);
    // three two-byte UTF-8 characters: 6 bytes + NUL = 7 > 4, but a latin1 count gives 4 and would miss the overflow
    expect(await st('char b[4]; strcpy(b, "ééé");')).toEqual(["INCONCLUSIVE"]);
    expect(await st('char b[4]; strcpy(b, R"(ééé)");')).toEqual(["INCONCLUSIVE"]);
    expect(await st('char b[4]; strcpy(b, u8"abcd");')).toEqual(["INCONCLUSIVE"]);
    expect(await st('char b[4]; strcpy(b, "abc??/");')).toEqual(["INCONCLUSIVE"]);
    // an ASCII raw string has an established length and still decides
    expect(await st('char b[4]; strcpy(b, R"(abcd)");')).toEqual(["FAIL"]);
    expect((await base('char b[4]; strcpy(b, R"(abcd)");')).rules[0]!.message).toMatch(/computed copy of 5 bytes/);
    expect((await base('char b[4]; strcpy(b, "ééé");')).rules[0]!.message).toMatch(/byte length is not established/);
    // strcpy stops at the first NUL: "a" + NUL fits in 4
    expect(await st('char b[4]; strcpy(b, "a\\0bcdefg");')).toEqual([]);
  });
  it("a repository declaration without a definition keeps the strcpy rule FAIL with the repository reason as note", async () => {
    const f = (decl: string) => snippet({ "a.cpp": `#include <cstring>\n${decl}\nvoid f() { char b[4]; strcpy(b, "abcd"); }\n` });
    for (const decl of ["char* strcpy(char*, const char*);", 'extern "C" char* strcpy(char* d, const char* s);', "using ::strcpy;", "using std::strcpy;", "struct S { void strcpy(char*, const char*); };", "namespace x { int strcpy; }"]) {
      expect((await f(decl)).rules.map((r) => r.status), decl).toEqual(["FAIL"]);
    }
    expect((await f("char* strcpy(char*, const char*);")).rules[0]!.message).toMatch(/exists in the repository/);
    const plain = await f("int unrelated(int);");
    expect(plain.rules.map((r) => r.status)).toEqual(["FAIL"]);
    expect(plain.rules[0]!.message).not.toMatch(/exists in the repository/);
  });
  it("strcpy FAILs on name match: using-directives and header-supplied macros are reported as notes", async () => {
    const using = await snippet({ "a.cpp": "#include <cstring>\nnamespace evil { void strcpy(char*, const char*); }\nusing namespace evil;\nvoid f() { char b[4]; strcpy(b, \"abcd\"); }\n" });
    expect(using.rules.map((r) => r.status)).toEqual(["FAIL"]);
    expect(using.rules[0]!.message).toMatch(/using-directive/);
    // a macro supplied by an included repository header changes the call; the header is scanned only as text
    const viaHeader = await snippet({
      "cfg.h": "#define strcpy(d, s) safe_copy(d, s, 1)\n",
      "a.cpp": "#include <cstring>\n#include \"cfg.h\"\nvoid f() { char b[4]; strcpy(b, \"abcd\"); }\n",
    });
    expect(viaHeader.rules.map((r) => r.status)).toEqual(["FAIL"]);
    // a macro living only in a header outside the scanned files cannot be seen at all: still FAIL on name
    const unseen = await snippet({ "a.cpp": "#include <cstring>\n#include \"outside.h\"\nvoid f() { char b[4]; strcpy(b, \"abcd\"); }\n" });
    expect(unseen.rules.map((r) => r.status)).toEqual(["FAIL"]);
    for (const x of [using, viaHeader, unseen]) expect(x.rules.some((r) => r.status === "FAIL")).toBe(true);
  });
  it("plain gets yields FAIL", async () => {
    const res = await snippet({ "a.cpp": "void f() { char b[8]; gets(b); }\n" });
    expect(res.rules.filter((r) => r.rule_id === "CDAS-CPP-GETS-CALL")).toMatchObject([
      { status: "FAIL", evidence_basis: "NAME_BASED_STATIC" },
    ]);
  });
  it("gets with a repository function named gets yields FAIL with the note", async () => {
    const res = await snippet({ "a.cpp": "char* gets(char*); void f() { char b[8]; gets(b); }\n" });
    const r = res.rules.find((x) => x.rule_id === "CDAS-CPP-GETS-CALL")!;
    expect(r.status).toBe("FAIL");
    expect(r.message).toMatch(/exists in the repository/);
  });
  it("strcpy overflow without <cstring> yields FAIL with the note", async () => {
    const res = await snippet({ "a.cpp": "void f() { char b[4]; strcpy(b, \"abcd\"); }\n" });
    const r = res.rules.find((x) => x.rule_id === "CDAS-CPP-STRCPY-LITERAL-OVERFLOW")!;
    expect(r.status).toBe("FAIL");
    expect(r.message).toMatch(/neither <string\.h> nor <cstring> is included/);
  });
  it("strcpy fitting buffer yields no rule", async () => {
    const res = await snippet({ "a.cpp": "#include <cstring>\nvoid f() { char b[10]; strcpy(b, \"abcd\"); }\n" });
    expect(res.rules.filter((r) => r.rule_id === "CDAS-CPP-STRCPY-LITERAL-OVERFLOW")).toEqual([]);
  });
  it("is deterministic over repeated runs (C++ rules)", async () => {
    const files = { "a.cpp": "#include <cstdio>\n#include <cstring>\nvoid f() { char b[4]; gets(b); strcpy(b, \"long_string\"); }\n" };
    const r1 = await snippet(files);
    const r2 = await snippet(files);
    expect(JSON.stringify(r1.rules)).toBe(JSON.stringify(r2.rules));
  });
  it("request-derived is a direct local alias; a call result referencing the request is only a related candidate", async () => {
    const src = [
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
    const a = await snippet({ "a.cpp": src });
    const obs = (line: number) => a.observations.find((o) => o.api === "strcpy" && o.location.line === line)!;
    expect(obs(9)).toMatchObject({ request_derived: [1], request_related: [] });
    expect(obs(10)).toMatchObject({ request_derived: [], request_related: [1] });
    expect(obs(11)).toMatchObject({ request_derived: [], request_related: [1] });
    expect(obs(9).path.map((s) => s.role)).toEqual(["source", "transform", "sink"]);
    expect(obs(10).path.some((s) => /unresolved/.test(s.note))).toBe(true);
    expect(obs(10).path.at(-1)!.note).toMatch(/request-related candidate/);
    expect(a.summary).toMatchObject({ request_derived_observations: 1, request_related_observations: 2 });
  });
  describe("local taint is flow-ordered and scope-aware", () => {
    const handler = (body: string): Promise<CppAnalysis> => snippet({
      "a.cpp": [
        "#include <httplib.h>", "#include <cstring>", "void run(httplib::Server& svr) {",
        '  svr.Get("/x", [](const httplib::Request& req, httplib::Response& res) {',
        "    char b[8];", ...body.split("\n"), "  });", "}", "",
      ].join("\n"),
    });
    const sinks = (a: CppAnalysis) => a.observations.filter((o) => o.api === "strcpy").map((o) => ({ derived: o.request_derived, related: o.request_related, path: o.path }));

    it("an unconditional reassignment from a constant drops the earlier taint", async () => {
      const s = sinks(await handler('const char* value = req.path;\nvalue = "constant";\nstrcpy(b, value);'));
      expect(s).toHaveLength(1);
      expect(s[0]).toMatchObject({ derived: [], related: [], path: [] });
    });
    it("a use before the reassignment is still request-derived, and re-tainting restores it", async () => {
      const s = sinks(await handler('const char* value = req.path;\nstrcpy(b, value);\nvalue = "constant";\nstrcpy(b, value);\nvalue = req.body;\nstrcpy(b, value);'));
      expect(s.map((x) => x.derived)).toEqual([[1], [], [1]]);
    });
    it("a reassignment under a branch cannot clear the taint: the path is unresolved, not established", async () => {
      const s = sinks(await handler('const char* value = req.path;\nif (res.status > 0) { value = "constant"; }\nstrcpy(b, value);'));
      expect(s[0]).toMatchObject({ derived: [], related: [1] });
      expect(s[0]!.path.some((p) => /not established/.test(p.note))).toBe(true);
      expect(s[0]!.path.at(-1)!.note).toMatch(/request-related candidate/);
    });
    it("a tainted assignment under a branch is only a candidate", async () => {
      const s = sinks(await handler('const char* value = "x";\nif (res.status > 0) { value = req.path; }\nstrcpy(b, value);'));
      expect(s[0]).toMatchObject({ derived: [], related: [1] });
    });
    it("an inner declaration shadows an outer tainted variable of the same name", async () => {
      const s = sinks(await handler('const char* value = req.path;\n{ const char* value = "constant"; strcpy(b, value); }\nstrcpy(b, value);'));
      expect(s.map((x) => x.derived)).toEqual([[], [1]]);
      expect(s[0]!.path).toEqual([]);
    });
    it("an inner declaration initialised from the request is tainted only inside its scope", async () => {
      const s = sinks(await handler('const char* value = "constant";\n{ const char* value = req.path; strcpy(b, value); }\nstrcpy(b, value);'));
      expect(s.map((x) => x.derived)).toEqual([[1], []]);
    });
    it("a nested function's parameter named like the request parameter shadows it", async () => {
      const s = sinks(await handler('auto f = [](const char* req) { strcpy(b, req); };'));
      expect(s[0]).toMatchObject({ derived: [], related: [] });
    });
    it("a compound assignment keeps taint; a later loop assignment makes an earlier loop use a candidate", async () => {
      const a = sinks(await handler('std::string s = req.body;\ns += "x";\nstrcpy(b, s);'));
      expect(a[0]!.derived).toEqual([1]);
      const l = sinks(await handler('const char* v = "x";\nfor (int i = 0; i < 2; i++) {\nstrcpy(b, v);\nv = req.path;\n}'));
      expect(l[0]).toMatchObject({ derived: [], related: [1] });
    });
    it("a declaration without an initializer takes the state of its first assignment", async () => {
      const s = sinks(await handler("const char* v;\nv = req.path;\nstrcpy(b, v);"));
      expect(s[0]!.derived).toEqual([1]);
    });
  });
  describe("lambda capture decides whether the handler's locals are visible", () => {
    const fn = (body: string): Promise<CppAnalysis> => snippet({
      "a.cpp": [
        "#include <httplib.h>", "#include <cstring>",
        "void handler(const httplib::Request& req, httplib::Response& res) {", "  char b[8];", ...body.split("\n"), "}",
        'void run(httplib::Server& svr) { svr.Get("/x", handler); }', "",
      ].join("\n"),
    });
    const sink = (a: CppAnalysis) => {
      const o = a.observations.filter((x) => x.api === "strcpy");
      expect(o).toHaveLength(1);
      return o[0]!;
    };

    it("a lambda without a capture does not see the request parameter", async () => {
      const o = sink(await fn("auto f = [](char* buffer) { strcpy(buffer, req.path); };"));
      expect(o).toMatchObject({ request_derived: [], request_related: [], path: [] });
    });
    it("a capture of another variable does not capture the request parameter", async () => {
      const o = sink(await fn("int other = 0;\nauto f = [other](char* buffer) { strcpy(buffer, req.path); };"));
      expect(o).toMatchObject({ request_derived: [], request_related: [] });
    });
    it("explicit and default captures make the request parameter visible", async () => {
      for (const cap of ["req", "&req", "=", "&", "&, req", "=, &res"]) {
        const o = sink(await fn(`auto f = [${cap}](char* buffer) { strcpy(buffer, req.path); };`));
        expect(o.request_derived, cap).toEqual([1]);
      }
    });
    it("a lambda parameter named like the request parameter shadows it, even with a capture", async () => {
      const o = sink(await fn("auto f = [&](const httplib::Request& req, char* buffer) { strcpy(buffer, req.path); };"));
      expect(o).toMatchObject({ request_derived: [], request_related: [] });
    });
    it("a nested lambda must be captured at every level", async () => {
      const ok = sink(await fn("auto f = [&]() { auto g = [&](char* d) { strcpy(d, req.path); }; };"));
      expect(ok.request_derived).toEqual([1]);
      const no = sink(await fn("auto f = [&]() { auto g = [](char* d) { strcpy(d, req.path); }; };"));
      expect(no).toMatchObject({ request_derived: [], request_related: [] });
    });
    it("an init-capture introduces its own variable carrying the initializer's state", async () => {
      expect(sink(await fn("auto f = [p = req.path](char* d) { strcpy(d, p); };")).request_derived).toEqual([1]);
      expect(sink(await fn('auto f = [p = "x"](char* d) { strcpy(d, p); };'))).toMatchObject({ request_derived: [], request_related: [] });
    });
    it("an init-capture reassigned to a constant before use is no longer request-derived", async () => {
      const o = sink(await fn('auto f = [p = req.path](char* d) mutable { p = "constant"; strcpy(d, p); };'));
      expect(o).toMatchObject({ request_derived: [], request_related: [], path: [] });
    });
    it("an init-capture reassigned back to request data is request-derived again", async () => {
      const o = sink(await fn('auto f = [p = "x", &req](char* d) mutable { p = req.body; strcpy(d, p); };'));
      expect(o.request_derived).toEqual([1]);
    });
    it("a conditional reassignment of an init-capture leaves the use unresolved", async () => {
      const o = sink(await fn('auto f = [p = req.path](char* d) mutable { if (d) { p = "c"; } strcpy(d, p); };'));
      expect(o).toMatchObject({ request_derived: [], request_related: [1] });
    });
    it("a nested lambda capturing an init-capture by reference is unresolved when it is reassigned afterwards", async () => {
      const ref = sink(await fn('auto f = [p = req.path](char* d) mutable { auto g = [&p, d]() { strcpy(d, p); }; p = "constant"; };'));
      expect(ref).toMatchObject({ request_derived: [], request_related: [1] });
      const copy = sink(await fn('auto f = [p = req.path](char* d) mutable { auto g = [p, d]() { strcpy(d, p); }; p = "constant"; };'));
      expect(copy.request_derived).toEqual([1]);
      const untouched = sink(await fn("auto f = [p = req.path](char* d) { auto g = [&p, d]() { strcpy(d, p); }; };"));
      expect(untouched.request_derived).toEqual([1]);
    });
    it("a nested init-capture copies the state of the outer init-capture at that point", async () => {
      const o = sink(await fn('auto f = [p = req.path](char* d) mutable { p = "c"; auto g = [q = p, d]() { strcpy(d, q); }; };'));
      expect(o).toMatchObject({ request_derived: [], request_related: [] });
    });
    it("a write after the sink in a mutable by-value lambda cannot change what the sink read", async () => {
      const clean = sink(await fn('const char* value = req.path;\nauto f = [value](char* buffer) mutable { strcpy(buffer, value); value = "constant"; };'));
      expect(clean.request_derived).toEqual([1]);
      const tainted = sink(await fn('const char* value = "x";\nauto f = [value, &req](char* buffer) mutable { strcpy(buffer, value); value = req.body; };'));
      expect(tainted).toMatchObject({ request_derived: [], request_related: [], path: [] });
      const dflt = sink(await fn('const char* value = req.path;\nauto f = [=](char* buffer) mutable { strcpy(buffer, value); value = "constant"; };'));
      expect(dflt.request_derived).toEqual([1]);
    });
    it("a write before the sink in a mutable by-value lambda does change it", async () => {
      const cleared = sink(await fn('const char* value = req.path;\nauto f = [value](char* buffer) mutable { value = "constant"; strcpy(buffer, value); };'));
      expect(cleared).toMatchObject({ request_derived: [], request_related: [] });
      const set = sink(await fn('const char* value = "x";\nauto f = [value, &req](char* buffer) mutable { value = req.body; strcpy(buffer, value); };'));
      expect(set.request_derived).toEqual([1]);
      const branch = sink(await fn('const char* value = req.path;\nauto f = [value](char* buffer) mutable { if (buffer) { value = "c"; } strcpy(buffer, value); };'));
      expect(branch).toMatchObject({ request_derived: [], request_related: [1] });
    });
    it("a by-reference capture stays unresolved when a write could affect the value", async () => {
      const o = sink(await fn('const char* value = req.path;\nauto f = [&value](char* buffer) { strcpy(buffer, value); value = "constant"; };'));
      expect(o).toMatchObject({ request_derived: [], request_related: [1] });
    });
    it("a by-reference capture is unresolved when the variable changes after the lambda; a copy is not", async () => {
      const ref = sink(await fn('const char* v = req.path;\nauto f = [&v](char* d) { strcpy(d, v); };\nv = "x";'));
      expect(ref).toMatchObject({ request_derived: [], request_related: [1] });
      const copy = sink(await fn('const char* v = req.path;\nauto f = [v](char* d) { strcpy(d, v); };\nv = "x";'));
      expect(copy.request_derived).toEqual([1]);
    });
  });
  it("class entries (Poco handler) classify; a detected framework without a pattern is an explicit gap", async () => {
    const a = await snippet({ "h.cpp": `#include <Poco/Net/HTTPRequestHandler.h>\nclass H : public Poco::Net::HTTPRequestHandler { public: void handleRequest(Poco::Net::HTTPServerRequest& req, Poco::Net::HTTPServerResponse& res) { char b[8]; strcpy(b, req.getURI().c_str()); } };\n` });
    expect(a.class_entries[0]).toMatchObject({ framework: "poco-net", status: "CLASSIFIED", methods: ["handleRequest"] });
    expect(a.observations.find((o) => o.api === "strcpy")!.request_related).toEqual([1]);
    const c = await snippet({ "x.cpp": `int main(){}\n` }, ["proxygen"]);
    expect(c.analyses.find((x) => x.analysis_id === "cpp.catalog.proxygen")!.status).toBe("NOT_PERFORMED");
  });
});
