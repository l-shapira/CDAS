import { describe, expect, it } from "vitest";
import { runInventory, scanIncludes, type Inventory } from "../src/index.js";
import { fixtureRepo } from "./fixtures.js";

/**
 * Stage 4a correction 4: `.h` language evidence. Project/target languages, compilation contexts and definitive
 * per-header classification are kept apart; only explicit, unconditional, uncontradicted direct compilation of a
 * header is DEFINITE. Nothing is configured, built or executed.
 */

const inv = (files: Record<string, string>): Inventory => runInventory(fixtureRepo(files)).inventory;
const hl = (i: Inventory) => i.inventory.cpp.header_language!;
const header = (i: Inventory, path: string) => {
  const h = hl(i).headers.find((x) => x.path === path);
  if (!h) throw new Error(`no attribution for ${path}`);
  return h;
};
const analysis = (i: Inventory, id: string) => i.analyses.find((a) => a.analysis_id === id);
const db = (entries: unknown[]): string => JSON.stringify(entries);

describe("compilation context is not classification", () => {
  it("a header shared by C and C++ translation units is BOTH_C_AND_CPP, with each context recorded", () => {
    const i = inv({
      "CMakeLists.txt": "project(mixed LANGUAGES C CXX)\nadd_library(core src/a.c src/b.cpp src/shared.h)\n",
      "src/shared.h": "#ifndef SHARED_H\n#define SHARED_H\n#ifdef __cplusplus\nextern \"C\" {\n#endif\nint f(int);\n#ifdef __cplusplus\n}\n#endif\n#endif\n",
      "src/a.c": "#include \"shared.h\"\nint f(int x) { return x; }\n",
      "src/b.cpp": "#include \"shared.h\"\nint g() { return f(1); }\n",
    });
    const h = header(i, "src/shared.h");
    expect(h.result).toBe("BOTH_C_AND_CPP");
    expect(h.included_by.map((a) => `${a.tu} ${a.language} ${a.via.join(">")} ${a.conditional}`)).toEqual(["src/a.c C src/a.c:1 false", "src/b.cpp C++ src/b.cpp:1 false"]);
    expect(h.declared_in).toEqual([{ source: "CMakeLists.txt:2", kind: "cmake-target-source", detail: expect.stringMatching(/does not compile headers/), conditional: false }]);
    expect(h.project_context).toEqual([{ source: "CMakeLists.txt:1", kind: "cmake-project", languages: ["C", "CXX"], basis: "explicit LANGUAGES", conditional: false }]);
    expect(h.reasons[0]).toMatch(/observed compilation context only \(C and C\+\+\); not a definitive language classification/);
    expect(analysis(i, "cpp.header-language")).toMatchObject({ status: "INCONCLUSIVE", units: ["src/shared.h"] });
    expect(i.gate.blockers.some((b) => b.startsWith("INCONCLUSIVE:cpp.header-language:"))).toBe(true);
  });

  it("a C++-only project does not make a C-compatible header C++: CPP_CONTEXT, never DEFINITE_CPP", () => {
    const i = inv({
      "CMakeLists.txt": "project(app LANGUAGES CXX)\nadd_executable(app src/main.cpp)\n",
      "src/capi.h": "#pragma once\n#ifdef __cplusplus\nextern \"C\" {\n#endif\ntypedef struct point { int x, y; } point;\n#ifdef __cplusplus\n}\n#endif\n",
      "src/main.cpp": "#include \"capi.h\"\nint main() { point p{}; return p.x; }\n",
      "include/unused.h": "#pragma once\nint unused(void);\n",
    });
    expect(header(i, "src/capi.h")).toMatchObject({ result: "CPP_CONTEXT", direct: [] });
    expect(header(i, "src/capi.h").reasons[0]).toMatch(/no unconditional direct compilation of this header with an explicit language flag or property/);
    const unused = header(i, "include/unused.h");
    expect(unused.result).toBe("INCONCLUSIVE");
    expect(unused.project_context.map((p) => p.languages.join(" "))).toEqual(["CXX"]);
    expect(unused.reasons).toEqual([
      "no translation unit in scope was observed including this header and it is not itself a compilation input",
      "project/target-level language declarations are recorded but never establish a header's language",
    ]);
    expect(hl(i).counts).toMatchObject({ DEFINITE_C: 0, DEFINITE_CPP: 0, CPP_CONTEXT: 1, INCONCLUSIVE: 1 });
  });

  it("CMake enabling C and C++ (project() default, enable_language) is recorded as project context only", () => {
    const i = inv({
      "CMakeLists.txt": "project(p)\nenable_language(CXX)\nadd_library(l src/c_only.c)\nif(WITH_CXX)\n  enable_language(CXX OPTIONAL)\nendif()\n",
      "src/c_only.c": "#include \"api.h\"\n",
      "src/api.h": "int api(void);\n",
    });
    const h = header(i, "src/api.h");
    expect(h.result).toBe("C_CONTEXT");
    expect(h.project_context).toEqual([
      { source: "CMakeLists.txt:1", kind: "cmake-project", languages: ["C", "CXX"], basis: "CMake default when project() names no languages (C and CXX)", conditional: false },
      { source: "CMakeLists.txt:2", kind: "cmake-enable_language", languages: ["CXX"], basis: "enable_language()", conditional: false },
      { source: "CMakeLists.txt:5", kind: "cmake-enable_language", languages: ["CXX"], basis: "enable_language()", conditional: true },
    ]);
    expect(i.inventory.cpp.toolchain).toContainEqual({ path: "CMakeLists.txt", key: "enable_language (line 2)", value: "CXX" });
  });
});

describe(".vcxproj evidence", () => {
  const proj = (items: string, defs = ""): string =>
    `<?xml version="1.0"?>\n<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">\n${defs}  <ItemGroup>\n${items}  </ItemGroup>\n</Project>\n`;

  it("ClInclude declares a header project item, not a language: INCONCLUSIVE without a consuming TU", () => {
    const i = inv({
      "Lib/Lib.vcxproj": proj(`    <ClCompile Include="impl.cpp" />\n    <ClInclude Include="api.h" />\n`),
      "Lib/impl.cpp": "int impl() { return 0; }\n",
      "Lib/api.h": "int impl();\n",
    });
    const h = header(i, "Lib/api.h");
    expect(h.result).toBe("INCONCLUSIVE");
    expect(h.declared_in).toEqual([{ source: "Lib/Lib.vcxproj", kind: "vcxproj-ClInclude", detail: "declared as a header project item (not a language declaration)", conditional: false }]);
    expect(h.reasons).toContain("project/target-level language declarations are recorded but never establish a header's language");
  });

  it("per-configuration CompileAs gives one context per configuration; a header consumed by both is BOTH_C_AND_CPP", () => {
    const defs =
      `  <ItemDefinitionGroup Condition="'$(Configuration)'=='Debug'"><ClCompile><CompileAs>CompileAsC</CompileAs><AdditionalIncludeDirectories>$(ProjectDir)inc;%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories></ClCompile></ItemDefinitionGroup>\n` +
      `  <ItemDefinitionGroup Condition="'$(Configuration)'=='Release'"><ClCompile><CompileAs>CompileAsCpp</CompileAs></ClCompile></ItemDefinitionGroup>\n`;
    const i = inv({
      "Lib/Lib.vcxproj": proj(`    <ClCompile Include="impl.c" />\n    <ClInclude Include="inc\\api.h" />\n`, defs),
      "Lib/impl.c": "#include <api.h>\n#include \"api.h\"\n",
      "Lib/inc/api.h": "int impl(void);\n",
    });
    const tu = hl(i).translation_units.find((t) => t.path === "Lib/impl.c")!;
    expect(tu.contexts.map((c) => `${c.language} ${c.explicit} ${c.conditional} ${c.configuration}`)).toEqual([
      "C true true '$(Configuration)'=='Debug'",
      "C++ true true '$(Configuration)'=='Release'",
      "C false false null",
    ]);
    expect(tu.contexts[0]!.unresolved_include_dirs).toEqual(["Lib/inc (under Condition '$(Configuration)'=='Debug')"]);
    const h = header(i, "Lib/inc/api.h");
    // <api.h> is not resolvable (the only include dir is configuration-conditional); "api.h" is not next to impl.c.
    expect(h.result).toBe("INCONCLUSIVE");
    expect(hl(i).unresolved_includes.map((u) => `${u.from} ${u.name}`)).toEqual(["Lib/impl.c:1 api.h", "Lib/impl.c:2 api.h"]);
    expect(analysis(i, "cpp.include-resolution")!.status).toBe("INCONCLUSIVE");
  });

  it("an unconditional include directory resolves the header; every configuration's language is kept", () => {
    const defs =
      `  <ItemDefinitionGroup><ClCompile><AdditionalIncludeDirectories>inc</AdditionalIncludeDirectories></ClCompile></ItemDefinitionGroup>\n` +
      `  <ItemDefinitionGroup Condition="'$(Configuration)'=='Cpp'"><ClCompile><CompileAs>CompileAsCpp</CompileAs></ClCompile></ItemDefinitionGroup>\n`;
    const i = inv({
      "Lib/Lib.vcxproj": proj(`    <ClCompile Include="impl.c" />\n    <ClInclude Include="inc\\api.h" />\n`, defs),
      "Lib/impl.c": "#include <api.h>\n",
      "Lib/inc/api.h": "int impl(void);\n",
    });
    const h = header(i, "Lib/inc/api.h");
    expect(h.result).toBe("BOTH_C_AND_CPP");
    expect(h.included_by.map((a) => `${a.language} ${a.configuration} ${a.conditional}`)).toEqual(["C++ '$(Configuration)'=='Cpp' true", "C null false"]);
  });

  it("explicit CompileAs on a header compiled as a ClCompile item is DEFINITE; conditional CompileAs is not", () => {
    const i = inv({
      "Lib/Lib.vcxproj": proj(
        `    <ClCompile Include="pch.h"><CompileAs>CompileAsCpp</CompileAs></ClCompile>\n` +
        `    <ClCompile Include="cfg.h"><CompileAs Condition="'$(Configuration)'=='Debug'">CompileAsC</CompileAs></ClCompile>\n`),
      "Lib/pch.h": "#pragma once\n",
      "Lib/cfg.h": "#pragma once\n",
    });
    expect(header(i, "Lib/pch.h")).toMatchObject({ result: "DEFINITE_CPP", direct: [{ language: "C++", explicit: true, conditional: false, basis: "explicit item CompileAs CompileAsCpp" }] });
    expect(header(i, "Lib/cfg.h").result).toBe("C_CONTEXT");
    expect(analysis(i, "cpp.header-language")!.units).toEqual(["Lib/cfg.h"]);
  });
});

describe("compile_commands.json", () => {
  const sources = {
    "src/x.c": "#include <shared.h>\n",
    "src/y.c": "#include \"local.h\"\n",
    "src/local.h": "int local(void);\n",
    "include/shared.h": "int shared(void);\n",
  };

  it("multiple configurations (databases) give distinct contexts; include dirs map through the entry's own root", () => {
    const i = inv({
      ...sources,
      "build-c/compile_commands.json": db([{ directory: "/home/u/repo/build-c", arguments: ["gcc", "-I../include", "-c", "../src/x.c"], file: "../src/x.c" }]),
      "build-cxx/compile_commands.json": db([{ directory: "/ci/checkout/build-cxx", command: "/usr/bin/g++ -I /ci/checkout/include -c /ci/checkout/src/x.c -o x.o", file: "/ci/checkout/src/x.c", output: "x.o" }]),
    });
    const tu = hl(i).translation_units.find((t) => t.path === "src/x.c")!;
    expect(tu.contexts.map((c) => `${c.language} | ${c.source} | ${c.configuration} | ${c.include_dirs.join(",")}`)).toEqual([
      "C | build-c/compile_commands.json#0 | build-c/compile_commands.json | include",
      "C++ | build-cxx/compile_commands.json#0 | build-cxx/compile_commands.json (output x.o) | include",
    ]);
    expect(tu.contexts[1]!.basis).toMatch(/C\+\+ driver 'g\+\+' compiles '\.c' input as C\+\+ \(driver default, not an explicit flag\)/);
    expect(header(i, "include/shared.h").result).toBe("BOTH_C_AND_CPP");
    // y.c is in no database: it falls back to its extension, and that is stated.
    expect(hl(i).translation_units.find((t) => t.path === "src/y.c")!.contexts).toMatchObject([{ language: "C", source: "file extension", basis: expect.stringMatching(/no compilation metadata lists this file/) }]);
    expect(header(i, "src/local.h").result).toBe("C_CONTEXT");
  });

  it("an explicit -x on the header itself, uncontradicted, is DEFINITE_C; a C++ consumer makes it BOTH", () => {
    const entry = { directory: "/r", arguments: ["clang", "-x", "c-header", "-c", "include/shared.h"], file: "include/shared.h" };
    const only = inv({ "src/x.c": sources["src/x.c"], "include/shared.h": sources["include/shared.h"], "compile_commands.json": db([entry, { directory: "/r", arguments: ["clang", "-Iinclude", "-c", "src/x.c"], file: "src/x.c" }]) });
    expect(header(only, "include/shared.h")).toMatchObject({ result: "DEFINITE_C", reasons: [] });
    expect(header(only, "include/shared.h").direct).toEqual([{ language: "C", basis: "explicit '-x c-header'", explicit: true, source: "compile_commands.json#0", configuration: "compile_commands.json", conditional: false }]);
    expect(analysis(only, "cpp.header-language")).toBeUndefined();

    const both = inv({ "src/x.cpp": sources["src/x.c"], "include/shared.h": sources["include/shared.h"], "compile_commands.json": db([entry, { directory: "/r", arguments: ["clang++", "-Iinclude", "-c", "src/x.cpp"], file: "src/x.cpp" }]) });
    expect(header(both, "include/shared.h").result).toBe("BOTH_C_AND_CPP");
    expect(header(both, "include/shared.h").reasons[0]).toMatch(/an explicit direct compilation exists, but other contexts or unresolved includes differ from it/);
  });

  it("MSVC /TP and /Tp<file> are explicit; a driver default (gcc on a .h, cl without a flag) is not", () => {
    const i = inv({
      "a.h": "", "b.h": "", "c.h": "", "d.h": "",
      "compile_commands.json": db([
        { directory: "C:/r", arguments: ["cl.exe", "/TP", "/c", "a.h"], file: "a.h" },
        { directory: "C:/r", command: "cl.exe /c /TpC:\\r\\b.h", file: "C:\\r\\b.h" },
        { directory: "/r", arguments: ["gcc", "-c", "c.h"], file: "c.h" },
        { directory: "C:/r", arguments: ["cl.exe", "/c", "d.h"], file: "d.h" },
      ]),
    });
    expect(["a.h", "b.h", "c.h", "d.h"].map((p) => header(i, p).result)).toEqual(["DEFINITE_CPP", "DEFINITE_CPP", "C_CONTEXT", "INCONCLUSIVE"]);
    expect(header(i, "c.h").direct[0]!.basis).toMatch(/compiles '\.h' input as C by extension \(not an explicit flag\)/);
    expect(header(i, "d.h").reasons[0]).toBe("every observed context has an unknown language");
  });

  it("missing and partial databases stay explicit", () => {
    const missing = inv(sources);
    expect(analysis(missing, "cpp.compile-metadata")).toBeUndefined(); // no C++ sources: C-only TUs are still attributed
    expect(hl(missing).compile_entries).toEqual([]);
    expect(header(missing, "include/shared.h").result).toBe("INCONCLUSIVE"); // <shared.h> unresolvable without include dirs

    const partial = inv({ ...sources, "compile_commands.json": db([{ directory: "/r", arguments: ["gcc", "-c", "src/x.c"] }, { directory: "/r", file: "src/y.c" }]) });
    const rec = partial.inventory.projects.find((p) => (p as { path: string }).path === "compile_commands.json") as { status: string; reasons: string[] };
    expect(rec.status).toBe("PARTIAL");
    expect(rec.reasons).toEqual(["entry 0 without a 'file' string", "entry 1 (src/y.c) has neither 'arguments' nor 'command'"]);
    expect(hl(partial).compile_entries).toMatchObject([{ index: 1, path: "src/y.c", compiler: null, language: null }]);
    expect(header(partial, "src/local.h")).toMatchObject({ result: "INCONCLUSIVE", reasons: ["every observed context has an unknown language", "1 compilation context(s) of unknown language"] });
    expect(hl(partial).translation_units.find((u) => u.path === "src/y.c")!.contexts[0]!.basis).toBe("entry has no compiler command: language not assumed");

    const bad = inv({ ...sources, "compile_commands.json": "{ not json" });
    expect(analysis(bad, "metadata.unreadable")!.units[0]).toMatch(/^compile_commands\.json: unreadable compilation database/);
    expect(header(bad, "src/local.h").result).toBe("C_CONTEXT");
  });
});

describe("CMake per-source LANGUAGE and unresolved inclusion", () => {
  it("an unconditional LANGUAGE source property on a header is DEFINITE; a conditional one is not", () => {
    const i = inv({
      "CMakeLists.txt": "project(p LANGUAGES C CXX)\nadd_library(l src/pch.h src/opt.h src/u.c)\nset_source_files_properties(src/pch.h PROPERTIES LANGUAGE CXX)\nif(MSVC)\n  set_property(SOURCE src/opt.h PROPERTY LANGUAGE C)\nendif()\n",
      "src/pch.h": "", "src/opt.h": "", "src/u.c": "",
    });
    expect(header(i, "src/pch.h")).toMatchObject({ result: "DEFINITE_CPP", direct: [{ basis: "explicit CMake LANGUAGE CXX source property (target 'l')", conditional: false }] });
    expect(header(i, "src/opt.h")).toMatchObject({ result: "C_CONTEXT", direct: [{ language: "C", explicit: true, conditional: true }] });
  });

  it("a macro include in a C++ TU blocks DEFINITE_C and is reported; conditional includes are flagged, guards are not", () => {
    const i = inv({
      "compile_commands.json": db([{ directory: "/r", arguments: ["gcc", "-x", "c", "-c", "pure.h"], file: "pure.h" }]),
      "pure.h": "#ifndef PURE_H\n#define PURE_H\n#include \"dep.h\"\n#endif\n",
      "dep.h": "",
      "main.cpp": "#define HDR \"pure.h\"\n#include HDR\n#ifdef FEATURE\n#include \"dep.h\"\n#endif\n",
    });
    const pure = header(i, "pure.h");
    expect(pure.result).toBe("C_CONTEXT");
    expect(pure.possible_unresolved_consumers).toEqual(["main.cpp:2 HDR"]);
    expect(pure.reasons.join(" ")).toMatch(/unresolved includes in contexts of another or unknown language may reach this header: main\.cpp:2 HDR/);
    const dep = header(i, "dep.h");
    expect(dep.included_by.map((a) => `${a.tu} ${a.language} ${a.conditional} ${a.via.join(">")}`)).toEqual(["main.cpp C++ true main.cpp:4", "pure.h C false pure.h:3"]);
    expect(dep.result).toBe("BOTH_C_AND_CPP");
    expect(analysis(i, "cpp.include-resolution")!.units).toEqual(["main.cpp:2 HDR: computed (macro) include: target not evaluated"]);
  });

  it("header language never changes C/C++ endpoint, security or value coverage", () => {
    const i = inv({ "compile_commands.json": db([{ directory: "/r", arguments: ["gcc", "-x", "c", "-c", "pure.h"], file: "pure.h" }]), "pure.h": "", "main.c": "#include \"pure.h\"\n" });
    expect(header(i, "pure.h").result).toBe("DEFINITE_C");
    for (const id of ["cpp.endpoints", "cpp.security", "cpp.values"]) {
      expect(analysis(i, id)!.status).toBe("NOT_PERFORMED");
      expect(analysis(i, id)!.units).toContain("pure.h");
    }
    expect(i.gate.complete_endpoint_verification).toBe(false);
  });
});

describe("#include scanning", () => {
  it("ignores comments and strings, joins continuations, distinguishes guards from conditions", () => {
    expect(scanIncludes("#ifndef G\n#define G\n/* #include \"no.h\" */\n// #include \"no2.h\"\n# include \\\n  \"yes.h\"\n#if X\n#include <cond.h>\n#endif\n#include_next <n.h>\n#endif\n")).toEqual([
      { line: 5, form: "quote", name: "yes.h", conditional: false },
      { line: 8, form: "angle", name: "cond.h", conditional: true },
      { line: 10, form: "include_next", name: "n.h", conditional: false },
    ]);
  });
});
