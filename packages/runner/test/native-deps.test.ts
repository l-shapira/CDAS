import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { detectNativeDependencies, listZipNames, nativeDependencyNotes, NATIVE_CAP_PER_KIND } from "../src/native-deps.js";

const detect = (files: Record<string, string>, extra: { listZip?: (p: string) => string[] } = {}) =>
  detectNativeDependencies({ paths: Object.keys(files), read: (p) => { const v = files[p]; if (v === undefined) throw new Error("missing"); return v; }, ...extra });
const find = (r: ReturnType<typeof detect>, kind: string, name: string) => r.items.find((i) => i.kind === kind && i.name === name);
const SHA = "0123456789abcdef0123456789abcdef01234567";

describe("Stage 10.10 native dependency detection", () => {
  it("C++: FetchContent pinned by commit or hash, unpinned by branch; ExternalProject; find_package; link libraries", () => {
    const r = detect({
      "CMakeLists.txt": [
        "# FetchContent_Declare(ignored GIT_TAG main)",
        `FetchContent_Declare(fmt GIT_REPOSITORY https://x/fmt.git GIT_TAG ${SHA})`,
        "FetchContent_Declare(spdlog GIT_REPOSITORY https://x/s.git GIT_TAG main)",
        "FetchContent_Declare(zlibsrc URL https://x/z.tgz URL_HASH SHA256=abc)",
        "ExternalProject_Add(ep URL https://x/e.tgz)",
        "find_package(OpenSSL 3.0 REQUIRED)",
        "find_package(ExactLib 2.4 EXACT REQUIRED)",
        "find_package(Boost REQUIRED)",
        "add_library(mine STATIC a.cpp)",
        "target_link_libraries(app PRIVATE mine m pthread OpenSSL::SSL)",
      ].join("\n"),
    });
    expect(find(r, "fetch_content", "fmt")).toMatchObject({ source: "declared_pinned", where: "CMakeLists.txt:2" });
    expect(find(r, "fetch_content", "spdlog")?.source).toBe("declared_unpinned");
    expect(find(r, "fetch_content", "zlibsrc")?.source).toBe("declared_pinned");
    expect(find(r, "fetch_content", "ignored")).toBeUndefined();
    expect(find(r, "external_project", "ep")?.source).toBe("declared_unpinned");
    expect(find(r, "find_package", "OpenSSL")?.source).toBe("unknown");
    expect(find(r, "find_package", "ExactLib")?.source).toBe("declared_pinned");
    expect(find(r, "find_package", "Boost")?.source).toBe("unknown");
    expect(find(r, "link_library", "m")?.source).toBe("unknown");
    expect(find(r, "link_library", "mine")).toBeUndefined();
    expect(find(r, "link_library", "OpenSSL::SSL")).toBeUndefined();
  });

  it("C++: vcpkg with and without a baseline, conan txt and py", () => {
    const withBase = detect({ "vcpkg.json": JSON.stringify({ "builtin-baseline": SHA, dependencies: ["fmt", { name: "zlib" }] }) });
    expect(withBase.items.map((i) => i.source)).toEqual(["declared_pinned", "declared_pinned"]);
    const override = detect({ "vcpkg.json": JSON.stringify({ dependencies: ["fmt"], overrides: [{ name: "fmt", version: "10.0.0" }] }) });
    expect(override.items[0]?.source).toBe("declared_pinned");
    const unpinned = detect({ "vcpkg.json": JSON.stringify({ dependencies: ["fmt"] }) });
    expect(unpinned.items[0]?.source).toBe("declared_unpinned");
    const conan = detect({ "conanfile.txt": "[requires]\nzlib/1.3.1\nfmt/[>=9]\n[generators]\nCMakeDeps\n", "sub/conanfile.py": "class C:\n    requires = 'boost/1.84.0'\n" });
    expect(find(conan, "conan", "zlib")?.source).toBe("declared_pinned");
    expect(find(conan, "conan", "fmt")?.source).toBe("declared_unpinned");
    expect(find(conan, "conan", "boost")?.source).toBe("declared_pinned");
    expect(find(conan, "conan", "CMakeDeps")).toBeUndefined();
  });

  it("vendored compiled files are listed by path only; .dll and .lib are Windows-only", () => {
    const r = detect({ "third/foo.lib": "", "third/foo.dll": "", "third/libbar.so": "", "third/libbar.a": "", "x.dylib": "", "addon.node": "", "py/ext.pyd": "" });
    expect(r.items.every((i) => i.source === "vendored")).toBe(true);
    expect(find(r, "prebuilt_file", "foo.dll")?.windows_only).toBe(true);
    expect(find(r, "prebuilt_file", "libbar.so")?.windows_only).toBe(false);
    expect(find(r, "prebuilt_file", "addon.node")?.ecosystem).toBe("node");
    expect(find(r, "prebuilt_file", "ext.pyd")?.ecosystem).toBe("python");
  });

  it("C#: DllImport and LibraryImport, system or vendored, Windows-only; runtimes/native folders; nupkg listing", () => {
    const r = detect({
      "A.cs": ["using System;", "class A {", "  [DllImport(\"kernel32.dll\")] static extern int F();", "  [System.Runtime.InteropServices.DllImport(\"libz\")] static extern int G();", "  [LibraryImport(\"mylib\")] static partial int H();", "}"].join("\n"),
      "native/mylib.dll": "",
      "src/runtimes/linux-x64/native/libq.so": "",
      "pkgs/Foo.1.0.0.nupkg": "",
    }, { listZip: (p) => (p.endsWith(".nupkg") ? ["lib/net8.0/Foo.dll", "runtimes/win-x64/native/foo.dll", "runtimes/linux-x64/native/libfoo.so"] : []) });
    expect(find(r, "dllimport", "kernel32.dll")).toMatchObject({ windows_only: true, source: "system", where: "A.cs:3" });
    expect(find(r, "dllimport", "libz")?.source).toBe("unknown");
    expect(find(r, "libraryimport", "mylib")).toMatchObject({ source: "vendored", windows_only: false });
    expect(r.items.some((i) => i.kind === "runtimes_native" && i.name === "linux-x64/libq.so" && !i.windows_only)).toBe(true);
    expect(r.items.filter((i) => i.kind === "nupkg_native").map((i) => [i.name, i.windows_only])).toEqual([["Foo.1.0.0.nupkg!runtimes/linux-x64/native/libfoo.so", false], ["Foo.1.0.0.nupkg!runtimes/win-x64/native/foo.dll", true]]);
  });

  it("Node: binding.gyp targets and locked packages that build native code on install", () => {
    const lock = { lockfileVersion: 3, packages: {
      "": {}, "node_modules/bcrypt": { version: "5.1.1", hasInstallScript: true, dependencies: { "node-addon-api": "^5", "@mapbox/node-pre-gyp": "^1" } },
      "node_modules/plain": { version: "1.0.0", hasInstallScript: true }, "node_modules/lib": { version: "1.0.0", dependencies: { "node-gyp": "1" } },
    } };
    const r = detect({ "binding.gyp": "{ 'targets': [ { 'target_name': 'addon', 'sources': ['a.cc'] } ] }", "package-lock.json": JSON.stringify(lock) });
    expect(find(r, "node_gyp", "addon")).toMatchObject({ source: "vendored", where: "binding.gyp:1" });
    expect(r.items.filter((i) => i.kind === "native_addon").map((i) => i.name)).toEqual(["bcrypt"]);
  });

  it("Python: extensions, cython, ctypes, cffi", () => {
    const r = detect({
      "setup.py": "from setuptools import Extension\next = Extension('pkg.fast', ['fast.c'])\n",
      "pyproject.toml": "[tool.setuptools]\next-modules = [{name='x', sources=['x.c']}]\n",
      "src/mod.pyx": "",
      "m.py": ["import ctypes", "a = ctypes.CDLL('libm.so.6')", "b = ctypes.WinDLL('user32')", "c = ffi.dlopen('libfoo.so')", "d = ctypes.util.find_library('c')"].join("\n"),
    });
    expect(find(r, "extension", "pkg.fast")).toBeDefined();
    expect(find(r, "extension", "ext-modules")).toBeDefined();
    expect(find(r, "cython", "mod.pyx")).toBeDefined();
    expect(find(r, "ctypes", "libm.so.6")?.source).toBe("unknown");
    expect(find(r, "ctypes", "user32")?.windows_only).toBe(true);
    expect(find(r, "ctypes", "libfoo.so")).toBeDefined();
    expect(find(r, "ctypes", "c")).toBeDefined();
  });

  it("is deterministic: the same input twice gives identical JSON, whatever the path order", () => {
    const files: Record<string, string> = { "CMakeLists.txt": "find_package(Zlib)\nFetchContent_Declare(a GIT_TAG main)\n", "b.cs": "[DllImport(\"x\")] extern", "t.dll": "" };
    const a = JSON.stringify(detect(files));
    const b = JSON.stringify(detectNativeDependencies({ paths: Object.keys(files).reverse(), read: (p) => files[p]! }));
    expect(a).toBe(b);
  });

  it("caps each kind at 500 and says how many were not listed", () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < NATIVE_CAP_PER_KIND + 7; i += 1) files[`libs/f${String(i).padStart(4, "0")}.so`] = "";
    const r = detect(files);
    expect(r.items.length).toBe(NATIVE_CAP_PER_KIND);
    expect(r.not_listed["cpp/prebuilt_file"]).toBe(7);
    expect(nativeDependencyNotes(r).join(" ")).toContain("7 more native dependencies of kind cpp/prebuilt_file are not listed");
  });

  it("a file that cannot be read (size limit or scope) is noted and skipped", () => {
    const r = detectNativeDependencies({ paths: ["CMakeLists.txt", "big.cs"], read: (p) => { if (p === "big.cs") throw new Error("over the limit"); return "find_package(Zlib)"; } });
    expect(r.skipped_files).toBe(1);
    expect(r.items.length).toBe(1);
    expect(nativeDependencyNotes(r).join(" ")).toContain("1 file(s) were over the size limit or could not be read");
  });

  it("writes plain notes: a summary per ecosystem, at most five lines, and the Windows-only sentence", () => {
    const r = detect({ "CMakeLists.txt": "FetchContent_Declare(spdlog GIT_TAG main)\nfind_package(Boost)\nfind_package(Zlib 1.2)\n", "x/w.dll": "", "x/a.lib": "", "x/b.lib": "", "x/c.lib": "" });
    const notes = nativeDependencyNotes(r);
    expect(notes[0]).toBe("Native dependencies found (C++): 7 (1 unpinned, 4 included in the project, 2 with provider/version not established). CDAS did not fetch, build or run them. The review continues from source.");
    expect(notes.filter((n) => n.includes(" at ")).length).toBe(5);
    expect(notes[1]).toContain("FetchContent 'spdlog' at CMakeLists.txt:1 is not pinned to a fixed version or commit (found by reading the text).");
    expect(notes.join(" ")).toContain("4 of these only exist on Windows, so they are only used in a Windows container (Docker in Windows containers mode; Windows 10 version 1809 or newer needed).");
    expect(notes.join(" ")).not.toMatch(/verified|installed/i);
  });

  it("reads only names from a .nupkg zip directory and never extracts", () => {
    const dir = testTempPath(import.meta.url, "fixtures-10-10");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const name = "runtimes/win-x64/native/a.dll";
    const nb = Buffer.from(name);
    const local = Buffer.alloc(30 + nb.length); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(nb.length, 26); nb.copy(local, 30);
    const cd = Buffer.alloc(46 + nb.length); cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(nb.length, 28); nb.copy(cd, 46);
    const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(1, 8); eocd.writeUInt16LE(1, 10); eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(local.length, 16);
    const f = join(dir, "p.nupkg");
    writeFileSync(f, Buffer.concat([local, cd, eocd]));
    expect(listZipNames(f)).toEqual([name]);
  });
});
