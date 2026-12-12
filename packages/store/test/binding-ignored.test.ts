import { describe, expect, it } from "vitest";
import { DEFAULT_LIMITS } from "@cdas/core";
import { computeBinding, GENERATED_FOLDERS, type ScopeSpec } from "../src/index.js";
import { fixtureRepo, write } from "./helpers.js";

/** .gitignore does not define review scope; the shared codebase file-type allowlist does. */

const scope: ScopeSpec = { allow: ["src/", "Resources/", "node_modules/", "bin/", "obj/", ".venv/", "notes/", "data/", "build/"], deny: [], tools: ["read"] };
const bind = (root: string) => computeBinding({ root, scope, components: { rule_set: "rs1", policy: "p1", context: "c1", config: "cfg1" }, tools: [{ name: "git", version: "fixture" }], env: { os: "test" } });
const paths = (root: string): string[] => bind(root).files.map((f) => f.path);

describe("the shared codebase file-type allowlist is enforced by source binding", () => {
  const ignore = ".gitignore";
  const rules = "Resources/tessdata/\nnotes/\nnode_modules/\nbin/\nobj/\n.venv/\n";

  it("binds accepted source regardless of .gitignore and excludes data and prose by file type", () => {
    const root = fixtureRepo({ "src/a.cs": "class A {}\n", [ignore]: rules });
    write(root, { "Resources/tessdata/eng.traineddata": "data", "notes/todo.txt": "x", "data/case.db": "db", "build/output.lib": "lib" });
    const got = paths(root);
    expect(got).toContain("src/a.cs");
    for (const p of ["Resources/tessdata/eng.traineddata", "notes/todo.txt", "data/case.db", "build/output.lib"]) expect(got).not.toContain(p);
  });

  it("still leaves out dependency, build-output and cache folders, wherever they sit", () => {
    const root = fixtureRepo({ "src/a.cs": "class A {}\n", [ignore]: rules });
    write(root, { "node_modules/pkg/index.js": "x", "bin/Debug/a.dll": "x", "obj/project.assets.json": "{}", ".venv/lib/x.py": "x", "src/sub/obj/gen.cs": "x", "Resources/tessdata/eng.traineddata": "data" });
    const got = paths(root);
    for (const p of ["node_modules/pkg/index.js", "bin/Debug/a.dll", "obj/project.assets.json", ".venv/lib/x.py", "src/sub/obj/gen.cs"]) expect(got).not.toContain(p);
    expect(got).not.toContain("Resources/tessdata/eng.traineddata");
  });

  it("excludes large model and data files before source binding", () => {
    const root = fixtureRepo({ "src/a.cs": "class A {}\n", [ignore]: `${rules}Resources/models/\n` });
    write(root, { "Resources/models/big.onnx.data": "x".repeat(2048), "Resources/tessdata/eng.traineddata": "data" });
    const b = computeBinding({ root, scope, components: { rule_set: "rs1", policy: "p1", context: "c1", config: "cfg1" }, tools: [{ name: "git", version: "fixture" }], env: { os: "test" }, limits: { ...DEFAULT_LIMITS, maxFileBytes: 1024 } });
    for (const p of ["Resources/models/big.onnx.data", "Resources/tessdata/eng.traineddata"]) expect(b.files.map((f) => f.path)).not.toContain(p);
    expect(b.files.map((f) => f.path)).toContain("src/a.cs");
  });

  it("filters both bound files and changed-file evidence by type, including ignored artifacts", () => {
    const root = fixtureRepo({ "src/a.cs": "class A {}\n", "data/case.db": "before", "build/link.lib": "old" , [ignore]: "build/\n" });
    write(root, { "src/a.cs": "class A { int changed; }\n", "data/case.db": "after", "build/link.lib": "new", "src/new.cs": "class N {}\n" });
    const b = bind(root);
    expect(b.files.map((f) => f.path)).toEqual(["src/a.cs", "src/new.cs"]);
    expect(b.changed_files).toEqual(["src/a.cs", "src/new.cs"]);
  });

  it("leaves out C++ build output next to a CMake project, but keeps a build/ folder in a Node package", () => {
    // The scope must name something (the schema needs at least one entry); the build folders are listed so only the generated-folder rule can leave them out.
    const cppScope: ScopeSpec = { allow: ["CMakeLists.txt", "src/", "build/", "vcpkg_installed/"], deny: [], tools: ["read"] };
    const nodeScope: ScopeSpec = { allow: ["package.json", "build/"], deny: [], tools: ["read"] };
    const cpp = fixtureRepo({ "CMakeLists.txt": "project(a)\n", "src/main.cpp": "int main(){}\n", [ignore]: "build/\n" });
    write(cpp, { "build/app.exe": "x", "build/CMakeFiles/a.o": "x", "vcpkg_installed/x64/z.lib": "x" });
    const got = computeBinding({ root: cpp, scope: cppScope, components: { rule_set: "rs1", policy: "p1", context: "c1", config: "cfg1" }, tools: [{ name: "git", version: "fixture" }], env: { os: "test" } }).files.map((f) => f.path);
    expect(got).toEqual(expect.arrayContaining(["CMakeLists.txt", "src/main.cpp"]));
    for (const p of ["build/app.exe", "build/CMakeFiles/a.o", "vcpkg_installed/x64/z.lib"]) expect(got).not.toContain(p);

    const node = fixtureRepo({ "package.json": "{}\n", "build/index.js": "x\n" });
    const kept = computeBinding({ root: node, scope: nodeScope, components: { rule_set: "rs1", policy: "p1", context: "c1", config: "cfg1" }, tools: [{ name: "git", version: "fixture" }], env: { os: "test" } }).files.map((f) => f.path);
    expect(kept).toContain("build/index.js");
  });

  it("the generated-folder list is fixed and small", () => {
    expect([...GENERATED_FOLDERS].sort()).toEqual([".gradle", ".idea", ".mypy_cache", ".pytest_cache", ".venv", ".vs", "__pycache__", "bin", "node_modules", "obj", "venv"]);
  });
});
