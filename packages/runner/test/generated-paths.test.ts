import { describe, expect, it } from "vitest";
import { uncoveredPaths } from "../src/env-discover.js";

describe("loose scripts: generated and vendored files are not project scripts", () => {
  it("skips node_modules, site-packages, and bin/obj below a .NET project, but keeps a bin folder with no .NET project above it", () => {
    const paths = ["App/App.csproj", "App/bin/Debug/net8.0/.playwright/package/lib/loader.js", "App/obj/x.js", "App/tools/real.js", "node_modules/pkg/index.js", "lib/site-packages/m.py", "bin/cli.js"];
    expect(uncoveredPaths(paths, [{ ecosystem: "dotnet", dir: "App" }], "node").sort()).toEqual(["App/tools/real.js", "bin/cli.js"]);
    expect(uncoveredPaths(["lib/site-packages/m.py", "app.py"], [], "python")).toEqual(["app.py"]);
  });
});

describe("a package.json inside generated output is not a Node project", () => {
  it("ignores a vendored package.json below a .NET project's bin folder and under node_modules, but keeps real ones", async () => {
    const { discoverEnvironment } = await import("../src/env-discover.js");
    const files: Record<string, string> = {
      "Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
      "Api/bin/Debug/net8.0/.playwright/package/package.json": '{"name":"playwright-core"}',
      "web/node_modules/x/package.json": '{"name":"x"}',
      "web/package.json": '{"name":"web"}',
    };
    const d = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? "" });
    expect(d.units.map((u) => u.id).sort()).toEqual(["dotnet:Api/Api.csproj", "node:web/package.json"]);
  });
});

describe("earlier C++ build output is detected next to a C++ project file", () => {
  it("uses the shared rule from core", async () => {
    const { nativeBuildOutput } = await import("@cdas/core");
    expect(nativeBuildOutput(["CMakeLists.txt", "main.cpp", "build/a.o", "web/build/x.js"]).sort()).toEqual(["build/a.o"]);
  });
});

describe("earlier .NET build output is left out of the container copy", () => {
  it("lists bin and obj files below a .NET project and nothing else", async () => {
    const { dotnetBuildOutputPaths } = await import("../src/env-discover.js");
    expect(dotnetBuildOutputPaths(["App/App.csproj", "App/bin/Debug/a.dll", "App/obj/b.cache", "App/src/c.cs", "bin/cli.js", "web/bin/x.js"]).sort()).toEqual(["App/bin/Debug/a.dll", "App/obj/b.cache"]);
  });
});
