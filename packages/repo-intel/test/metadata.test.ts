import { describe, expect, it } from "vitest";
import { isCodebaseFile } from "@cdas/core";
import {
  classifyFile, cmakeCommands, parseBindingGyp, parseCompileCommands, parseGraphqlSdl, parseOpenApi, parsePackageJson, parseRequirementsTxt, parseVcxproj,
} from "../src/index.js";

describe("metadata readers treat build files as data", () => {
  it("the shared codebase allowlist admits the build metadata names the classifier recognizes", () => {
    const paths = [
      "package.json", "pyproject.toml", "requirements.txt", "requirements-dev.txt", "Pipfile", "Pipfile.lock",
      "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "setup.py", "setup.cfg", "environment.yml",
      "conda-environment.yaml", "App.csproj", "App.fsproj", "App.vbproj", "App.sln", "App.slnx",
      "Directory.Build.props", "Directory.Packages.targets", "NuGet.Config", "packages.config", "global.json",
      "CMakeLists.txt", "tool.cmake", "CMakePresets.json", "compile_commands.json", "App.vcxproj",
      "App.vcxproj.filters", "vcpkg.json", "conanfile.txt", "conanfile.py", "Makefile", "tool.mk",
      "meson.build", "meson_options.txt", "BUILD.bazel", "SConstruct", "SConscript", "premake5.lua",
      "xmake.lua", "binding.gyp",
    ];
    for (const path of paths) expect(isCodebaseFile(path), path).toBe(true);
  });

  it("tokenizes CMake (quotes, bracket args/comments, nested parens) without evaluating it", () => {
    const cmds = cmakeCommands('#[[ block\ncomment ]]\nset(X "a b" [=[raw ) arg]=] (nested))\n  add_executable(app main.cpp) # trailing\n');
    expect(cmds).toEqual([
      { name: "set", args: ["X", "a b", "raw ) arg", "(nested)"], line: 3 },
      { name: "add_executable", args: ["app", "main.cpp"], line: 4 },
    ]);
  });
  it("YAML OpenAPI is detected but its operations are NOT_PERFORMED (no YAML parser approved)", () => {
    expect(parseOpenApi("api.yaml", "# c\nopenapi: 3.1.0\npaths: {}\n")).toMatchObject({ status: "NOT_PERFORMED", version: "3.1.0", operations: [] });
    expect(parseOpenApi("other.yaml", "name: x\n")).toBeNull();
    expect(parseOpenApi("swagger.json", JSON.stringify({ swagger: "2.0", basePath: "/v2", paths: { "/p": { get: {} } } }))!.operations.map((o) => o.path)).toEqual(["/v2/p"]);
    expect(parseOpenApi("m.json", JSON.stringify({ openapi: "3.0.0", servers: [{ url: "https://a/x" }, { url: "https://b/y" }], paths: {} }))!.status).toBe("PARTIAL");
  });
  it("GraphQL SDL root fields (incl. custom schema roots and arguments)", () => {
    const d = parseGraphqlSdl("s.graphql", "schema { query: Root }\ntype Root { order(id: ID!): Order total(by: [String] = [\"a\"]): Int }\nextend type Mutation { pay(amount: Int): Boolean }\ntype Order { id: ID }\n");
    expect(d.operations.map((o) => `${o.method} ${o.path}`)).toEqual(["QUERY order", "QUERY total", "MUTATION pay"]);
  });
  it("malformed manifests are INCONCLUSIVE, never silently empty", () => {
    expect(parsePackageJson("package.json", "{ nope")).toMatchObject({ status: "INCONCLUSIVE" });
    expect(parseVcxproj("a.vcxproj", "not xml")).toMatchObject({ status: "INCONCLUSIVE" });
    expect(parseCompileCommands("compile_commands.json", "{}").record).toMatchObject({ status: "INCONCLUSIVE" });
    expect(parseBindingGyp("binding.gyp", "{}")).toMatchObject({ status: "INCONCLUSIVE" });
  });
  it("classifies C++ sources, headers, ambiguous headers and build metadata", () => {
    expect(classifyFile("src/a.cxx").language).toBe("cpp");
    expect(classifyFile("inc/a.hpp").language).toBe("cpp");
    expect(classifyFile("inc/a.h").language).toBe("c-or-cpp-header");
    expect(classifyFile("CMakePresets.json").format).toBe("cmake-presets");
    expect(classifyFile("sub/meson.build").format).toBe("meson");
    expect(classifyFile("tests/foo_test.cpp").roles).toContain("test");
    expect(classifyFile(".github/workflows/ci.yml").roles).toContain("ci");
  });
  it("classifies Python source, stubs, notebooks, project metadata, lockfiles and tests explicitly", () => {
    expect(classifyFile("src/app.py")).toMatchObject({ language: "python", roles: [], format: null });
    expect(classifyFile("src/app.pyi").language).toBe("python");
    expect(classifyFile("notebooks/demo.ipynb").language).toBe("python");
    expect(classifyFile("pyproject.toml")).toMatchObject({ language: null, format: "pyproject-toml", roles: ["config", "manifest"] });
    expect(classifyFile("requirements-dev.txt")).toMatchObject({ format: "requirements-txt", roles: ["manifest"] });
    expect(classifyFile("poetry.lock").roles).toEqual(["lockfile", "manifest"]);
    expect(classifyFile("pylock.toml")).toMatchObject({ format: "pylock-toml", roles: ["lockfile", "manifest"] });
    expect(classifyFile("tests/test_app.py").test_evidence).toContain("directory segment 'tests/'");
    expect(classifyFile("src/app_test.py").test_evidence).toContain("Python test module");
  });
  it("reads simple requirements declarations as data and marks unresolved syntax partial", () => {
    expect(parseRequirementsTxt("requirements.txt", "requests>=2.31,<3\nflask[async]==3.0; python_version >= '3.10'\n-r base.txt\n")).toMatchObject({
      status: "PARTIAL",
      dependencies: [
        { name: "flask", version: "==3.0", scope: "requirements" },
        { name: "requests", version: ">=2.31,<3", scope: "requirements" },
      ],
    });
    expect(parseRequirementsTxt("requirements.txt", "requests>=2.31\\\n,<3\n").dependencies[0]?.version).toBe(">=2.31,<3");
  });
});
