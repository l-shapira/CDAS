import { describe, expect, it } from "vitest";
import { discoverEnvironment } from "../src/env-discover.js";

describe("bounded build manifest ownership", () => {
  it.each([
    [["Makefile", "makefile"], "makefile"],
    [["Makefile", "makefile", "GNUmakefile"], "GNUmakefile"],
  ])("selects the GNU Make default for %j", (paths, selected) => {
    const discovery = discoverEnvironment({ paths, read: () => "all:\n\ttrue\n" });
    expect(discovery.units.map(unit => unit.manifest)).toEqual([selected]);
  });

  it("selects the enclosing CMake project, retains nested declarations, and isolates a neighboring project", () => {
    const files: Record<string, string> = {
      "CMakeLists.txt": "project(root LANGUAGES CXX)\nadd_subdirectory(child)\n",
      "child/CMakeLists.txt": "project(child LANGUAGES CXX)\nadd_executable(child child.cpp)\n",
      "child/child.cpp": "int main(){return 0;}\n",
      "neighbor/CMakeLists.txt": "project(neighbor LANGUAGES CXX)\nadd_executable(neighbor main.cpp)\n",
      "neighbor/main.cpp": "int main(){return 0;}\n",
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files), read: path => files[path] ?? null });

    expect(discovery.units.map(unit => unit.id)).toEqual(["cmake:CMakeLists.txt", "cmake:neighbor/CMakeLists.txt"]);
    expect(discovery.units[0]!.declarations).toContainEqual(expect.objectContaining({ kind: "cmake.language", path: "child/CMakeLists.txt", value: "CXX" }));
    expect(discovery.units[1]!.declarations).toContainEqual(expect.objectContaining({ kind: "cmake.language", path: "neighbor/CMakeLists.txt", value: "CXX" }));
    expect(discovery.units[0]!.declarations.some(declaration => declaration.path.startsWith("neighbor/"))).toBe(false);
  });

  it("keeps an unreadable manifest explicit and does not infer its declarations", () => {
    const discovery = discoverEnvironment({
      paths: ["CMakeLists.txt", "main.cpp"],
      read: path => path === "CMakeLists.txt" ? null : "int main(){return 0;}\n",
    });

    expect(discovery.units.map(unit => unit.id)).toEqual(["cmake:CMakeLists.txt"]);
    expect(discovery.units[0]!.declarations).toEqual([]);
    expect(discovery.problems).toEqual([expect.objectContaining({ path: "CMakeLists.txt", message: expect.stringContaining("unreadable") })]);
  });

  it("does not assign a nested manifest claimed by multiple parents to either project", () => {
    const files: Record<string, string> = {
      "CMakeLists.txt": "project(first LANGUAGES CXX)\nadd_subdirectory(shared)\n",
      "other/CMakeLists.txt": "project(second LANGUAGES CXX)\nadd_subdirectory(../shared)\n",
      "shared/CMakeLists.txt": "project(shared LANGUAGES CXX)\n",
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files), read: path => files[path] ?? null });

    expect(discovery.units.map(unit => unit.id)).toEqual(["cmake:CMakeLists.txt", "cmake:other/CMakeLists.txt", "cmake:shared/CMakeLists.txt"]);
    expect(discovery.problems).toContainEqual(expect.objectContaining({ path: "shared/CMakeLists.txt", message: expect.stringContaining("multiple possible parents") }));
    expect(discovery.units.find(unit => unit.id === "cmake:CMakeLists.txt")!.declarations.some(declaration => declaration.path === "shared/CMakeLists.txt")).toBe(false);
    expect(discovery.units.find(unit => unit.id === "cmake:other/CMakeLists.txt")!.declarations.some(declaration => declaration.path === "shared/CMakeLists.txt")).toBe(false);
  });

  it("keeps cyclic CMake declarations visible instead of returning an empty project set", () => {
    const files: Record<string, string> = {
      "one/CMakeLists.txt": "project(one LANGUAGES CXX)\nadd_subdirectory(../two)\n",
      "two/CMakeLists.txt": "project(two LANGUAGES CXX)\nadd_subdirectory(../one)\n",
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files), read: path => files[path] ?? null });

    expect(discovery.units.map(unit => unit.id)).toEqual(["cmake:one/CMakeLists.txt", "cmake:two/CMakeLists.txt"]);
    expect(discovery.problems).toContainEqual(expect.objectContaining({ message: expect.stringContaining("form a cycle") }));
  });
});
