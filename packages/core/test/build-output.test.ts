import { describe, expect, it } from "vitest";
import { nativeBuildOutput } from "../src/build-output.js";

// Build folders are output only next to a C/C++ project file; the same name elsewhere is source.
describe("nativeBuildOutput", () => {
  it("CMake project: build, cmake-build-*, CMakeFiles, _deps, vcpkg_installed are output; src and CMakeLists are not", () => {
    const paths = ["CMakeLists.txt", "src/main.cpp", "build/app.exe", "build/CMakeFiles/a.o", "cmake-build-debug/x.o", "vcpkg_installed/x64/lib/z.lib", "out/a.obj", "src/build/helper.cpp"];
    // src/build/helper.cpp is source: its build/ folder is not directly inside the folder holding CMakeLists.txt
    expect(nativeBuildOutput(paths).sort()).toEqual(["build/CMakeFiles/a.o", "build/app.exe", "cmake-build-debug/x.o", "out/a.obj", "vcpkg_installed/x64/lib/z.lib"].sort());
  });

  it("Visual Studio project: Debug, Release and x64 below the .vcxproj folder are output", () => {
    const paths = ["App/App.vcxproj", "App/main.cpp", "App/Debug/App.pdb", "x64/Release/App.exe", "App/x64/Release/App.exe"];
    // x64/ at the root is not below a project folder (the root holds no project file), so it stays
    expect(nativeBuildOutput(paths).sort()).toEqual(["App/Debug/App.pdb", "App/x64/Release/App.exe"]);
  });

  it("a Node package with its own build/ folder keeps it", () => {
    expect(nativeBuildOutput(["package.json", "build/index.js", "out/x.js", "Release/notes.md"])).toEqual([]);
  });

  it("a Makefile marks a C/C++ project only when C/C++ source is below it", () => {
    expect(nativeBuildOutput(["Makefile", "main.c", "build/main.o"])).toEqual(["build/main.o"]);
    expect(nativeBuildOutput(["Makefile", "site.py", "build/lib.py"])).toEqual([]);
  });

  it("a nested C++ project does not make its sibling's build folder output", () => {
    expect(nativeBuildOutput(["lib/CMakeLists.txt", "lib/build/a.o", "web/package.json", "web/build/app.js"])).toEqual(["lib/build/a.o"]);
  });

  it("is deterministic and keeps input order", () => {
    const paths = ["CMakeLists.txt", "build/b.o", "build/a.o"];
    expect(nativeBuildOutput(paths)).toEqual(["build/b.o", "build/a.o"]);
    expect(nativeBuildOutput(paths)).toEqual(nativeBuildOutput(paths));
  });

  it("rejects input that is not a list of strings", () => {
    expect(() => nativeBuildOutput(null as unknown as string[])).toThrow(TypeError);
    expect(() => nativeBuildOutput([1 as unknown as string])).toThrow(TypeError);
  });
});
