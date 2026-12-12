import { describe, expect, it } from "vitest";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { BUILD_BACKENDS, ENV_DEFAULTS } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";

const MCP_TIMEOUT_MS = 6 * 60 * 60_000 + 30 * 60_000;
const TEST_TIMEOUT_MS = MCP_TIMEOUT_MS + 5 * 60_000;

describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("five-ecosystem simultaneous Linux + Windows review", () => {
  it("builds and tests Node, Python, C++, ASP.NET (Linux) and C# WinForms (Windows) together with full CDAS sweep", async () => {
    const flit = BUILD_BACKENDS.find((p) => p.name === "flit-core")!;
    const wheel = flit.files[0]!;
    const aspnetCsproj = [
      '<Project Sdk="Microsoft.NET.Sdk.Web">',
      "  <PropertyGroup>",
      "    <TargetFramework>net8.0</TargetFramework>",
      "    <Nullable>enable</Nullable>",
      "    <ImplicitUsings>enable</ImplicitUsings>",
      "  </PropertyGroup>",
      "</Project>",
      "",
    ].join("\n");
    const aspnetProgram = [
      "var builder = WebApplication.CreateBuilder(args);",
      "var app = builder.Build();",
      'app.MapGet("/health", () => Results.Ok(new { status = "ok" }));',
      "app.Run();",
      "",
    ].join("\n");
    const desktopCsproj = [
      '<Project Sdk="Microsoft.NET.Sdk">',
      "  <PropertyGroup>",
      "    <OutputType>WinExe</OutputType>",
      "    <TargetFramework>net8.0-windows</TargetFramework>",
      "    <UseWindowsForms>true</UseWindowsForms>",
      "    <Nullable>enable</Nullable>",
      "  </PropertyGroup>",
      "</Project>",
      "",
    ].join("\n");
    const desktopProgram = [
      "using System;",
      "using System.Windows.Forms;",
      "namespace DesktopApp;",
      "internal static class Program {",
      "  [STAThread]",
      "  static void Main() { ApplicationConfiguration.Initialize(); }",
      "}",
      "",
    ].join("\n");

    const files = {
      // 1. Node
      "web/package.json": JSON.stringify({
        name: "five-eco-web",
        version: "1.0.0",
        engines: { node: ENV_DEFAULTS.node.version },
        dependencies: { semver: "7.7.3" },
        scripts: { build: "node build.cjs", test: "node --test --test-reporter=tap test.cjs" },
      }),
      "web/package-lock.json": JSON.stringify({
        name: "five-eco-web",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": { name: "five-eco-web", version: "1.0.0", dependencies: { semver: "7.7.3" }, engines: { node: ENV_DEFAULTS.node.version } },
          "node_modules/semver": {
            version: "7.7.3",
            resolved: "https://registry.npmjs.org/semver/-/semver-7.7.3.tgz",
            integrity: "sha512-SdsKMrI9TdgjdweUSR9MweHA4EJ8YxHn8DFaDisvhVlUOe4BF1tLD7GAj0lIqWVl+dPb/rExr0Btby5loQm20Q==",
            bin: { semver: "bin/semver.js" },
            engines: { node: ">=10" },
          },
        },
      }),
      "web/build.cjs": "const fs=require('node:fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt','web-ok\\n');\n",
      "web/test.cjs": "const {test}=require('node:test');const assert=require('node:assert/strict');test('node build and dep',()=>{assert.equal(require('semver').valid('7.7.3'),'7.7.3');assert.equal(require('node:fs').readFileSync('dist/out.txt','utf8').trim(),'web-ok');});\n",

      // 2. Python
      "api/pyproject.toml": `[project]\nname="five-eco-api"\nversion="1.0.0"\ndependencies=["flit-core==${flit.version}"]\n`,
      "api/.python-version": "3.14.8\n",
      "api/pylock.toml": `lock-version="1.0"\n[[packages]]\nname="${flit.name}"\nversion="${flit.version}"\n[[packages.wheels]]\nname="${wheel.filename}"\nurl="${wheel.url}"\n[packages.wheels.hashes]\nsha256="${wheel.sha256}"\n`,
      "api/test_api.py": `import flit_core, sys\ndef test_python_locked():\n    assert flit_core.__version__ == '${flit.version}'\n    assert sys.prefix.startswith('/work/.cdas-python/')\n`,

      // 3. C++ (CMake + CTest)
      "native/CMakeLists.txt": [
        "cmake_minimum_required(VERSION 3.20)",
        "project(five_eco_native LANGUAGES CXX)",
        "set(CMAKE_CXX_STANDARD 17)",
        "add_executable(calc calc.cpp)",
        "enable_testing()",
        "add_test(NAME calc_ok COMMAND calc)",
        "",
      ].join("\n"),
      "native/calc.cpp": "#include <iostream>\nint main(){std::cout<<\"42\\n\";return 0;}\n",

      // 4. ASP.NET (Linux .NET 8 Web API)
      "aspnet/AspNetApp.csproj": aspnetCsproj,
      "aspnet/Program.cs": aspnetProgram,

      // 5. C# Windows (net8.0-windows WinForms)
      "desktop/DesktopApp.csproj": desktopCsproj,
      "desktop/Program.cs": desktopProgram,
    };

    const root = fixtureRepo(files);
    const reportsDir = testTempPath(import.meta.url, "five-eco-reports");
    const config = testTempPath(import.meta.url, "five-eco-config.json");
    mkdirSync(reportsDir, { recursive: true });
    writeFileSync(config, JSON.stringify({
      schema: "cdas.config.v1",
      memory_dir: testTempPath(import.meta.url, "five-eco-memory"),
      reports_dir: reportsDir,
      temp_dir: process.env.CDAS_TEMP_DIR,
      setup: { downloads: "registry_only", dependency_source: "download_pinned", logging: "on", toolchain_updates: "off", run_approval: "once_per_project" },
    }));

    const client = new Client({ name: "dede-five-ecosystem", version: "1" });
    await client.connect(new StdioClientTransport({
      command: process.execPath,
      args: [join(import.meta.dirname, "../dist/main.js"), "--config", config],
      env: Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
    }));
    try {
      const started = Date.now();
      const response = await client.callTool({ name: "cdas_test", arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: MCP_TIMEOUT_MS });
      const elapsedMs = Date.now() - started;
      const result = JSON.parse((response.content as Array<{ text: string }>)[0]!.text) as {
        status: string;
        reasons: string[];
        commands: Array<{ command: string; outcome: string; exit_code: number | null }>;
        environment_parts?: Array<{ group: string; status: string }>;
      };

      const evidenceDir = process.env.CDAS_INTEGRATION_EVIDENCE;
      const reportFiles = readdirSync(reportsDir).filter((f) => f.endsWith(".txt"));
      const repoReport = reportFiles.find((f) => f.includes(basename(root))) ?? reportFiles[0];
      const reportText = repoReport ? readFileSync(join(reportsDir, repoReport), "utf8") : "";
      if (evidenceDir) {
        mkdirSync(evidenceDir, { recursive: true });
        writeFileSync(join(evidenceDir, "response.json"), JSON.stringify(result, null, 2));
        writeFileSync(join(evidenceDir, "timing.json"), JSON.stringify({ elapsedMs }, null, 2));
        if (reportText) writeFileSync(join(evidenceDir, "report.txt"), reportText);
      }

      const failedCommands = result.commands.filter((c) => c.outcome !== "EXITED" || c.exit_code !== 0);
      expect(response.isError, JSON.stringify(result)).not.toBe(true);
      expect(result.status, JSON.stringify({ reasons: result.reasons, failedCommands })).toBe("EXECUTED");
      expect(failedCommands).toEqual([]);
      // Verify all 5 ecosystems executed: Node, Python, C++ CMake/CTest, ASP.NET, and Windows C# WinForms.
      const cmdTexts = result.commands.map((c) => c.command);
      expect(cmdTexts.some((c) => c.includes("npm") || c.includes("test.cjs"))).toBe(true);
      expect(cmdTexts.some((c) => c.includes(".cdas-test-harness.py"))).toBe(true);
      expect(cmdTexts.some((c) => c.includes("ctest"))).toBe(true);
      expect(cmdTexts.some((c) => c.includes("AspNetApp.csproj"))).toBe(true);
      expect(cmdTexts.some((c) => c.includes("DesktopApp.csproj"))).toBe(true);

      // Verify full CDAS report was written with no identity mismatches or false INCOMPLETE outcomes on core analysis tools.
      expect(reportFiles.length).toBeGreaterThan(0);
      expect(reportText).not.toContain("Identity mismatch at dede_export_digest");
      expect(reportText).not.toContain("cdas_inventory: INCOMPLETE");
      expect(reportText).not.toContain("cdas_get_context: INCOMPLETE");
      expect(reportText).not.toContain("cdas_trace_dataflow: INCOMPLETE");
      expect(reportText).not.toContain("cdas_challenge_plan: INCOMPLETE");
      expect(reportText).toContain("cdas_test: COMPLETED");
    } finally {
      await client.close();
    }
  }, TEST_TIMEOUT_MS);
});
