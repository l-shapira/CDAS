import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { describe, expect, it } from "vitest";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";

const MCP_TIMEOUT_MS = 30 * 60_000;
const TEST_TIMEOUT_MS = MCP_TIMEOUT_MS + 60_000;

interface MatrixOutcome {
  status: string;
  isError: boolean;
  commands: Array<{ command?: string; outcome?: string; exit_code?: number | null }>;
  executionComplete?: boolean;
  summaryLine: string;
  incompleteLines: string[];
  elapsedMs: number;
}

async function runFullCdas(name: string, root: string): Promise<MatrixOutcome> {
  const reportsDir = testTempPath(import.meta.url, `${name}-reports`);
  const config = testTempPath(import.meta.url, `${name}-config.json`);
  const memory = testTempPath(import.meta.url, `${name}-memory`);
  mkdirSync(reportsDir, { recursive: true });
  writeFileSync(config, JSON.stringify({
    schema: "cdas.config.v1",
    memory_dir: memory,
    temp_dir: process.env.CDAS_TEMP_DIR,
    reports_dir: reportsDir,
    setup: { downloads: "registry_only", dependency_source: "download_pinned", logging: "on", toolchain_updates: "off", run_approval: "once_per_project" },
  }));
  const client = new Client({ name: `two-axis-${name}`, version: "1" });
  await client.connect(new StdioClientTransport({
    command: process.execPath,
    args: [join(import.meta.dirname, "../dist/main.js"), "--config", config],
    env: Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
  }));
  try {
    const started = Date.now();
    const res = await client.callTool({ name: "cdas_test", arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: MCP_TIMEOUT_MS });
    const elapsedMs = Date.now() - started;
    const parsed = JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
      status?: string;
      commands?: Array<{ command?: string; outcome?: string; exit_code?: number | null }>;
      run_manifest?: { executionComplete?: boolean };
    };
    const reportPath = join(reportsDir, `cdas-report-${basename(root)}.txt`);
    const lines = readFileSync(reportPath, "utf8").split(/\r?\n/);
    return {
      status: String(parsed.status ?? "UNKNOWN"),
      isError: Boolean(res.isError),
      commands: parsed.commands ?? [],
      executionComplete: parsed.run_manifest?.executionComplete,
      summaryLine: lines.find(l => l.startsWith("Completed ")) ?? "",
      incompleteLines: lines.filter(l => /\[(INCOMPLETE|ERROR|REFUSED)\]/.test(l)),
      elapsedMs,
    };
  } finally {
    await client.close();
  }
}

/**
 * Axis 2 live Docker verification matrix (Axis 1 lives in dede-five-ecosystem-docker.test.ts).
 * Verifies minimal / zero-dependency / multi-subproject / broken-build shapes directly
 * against packages/mcp/dist/main.js over MCP stdio.
 */
describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("Axis 2 live Docker matrix (minimal, zero-dep, broken-build)", () => {
  it("executes zero-dependency multi-subproject Node.js with top-level JS files", async () => {
    const root = fixtureRepo({
      "program1/package.json": JSON.stringify({ name: "sample1", version: "1.0.0", private: true, scripts: { start: "node Program1.js" } }),
      "program1/Program1.js": "console.log('hello 1');\n",
      "program2/package.json": JSON.stringify({ name: "sample2", version: "1.0.0", private: true, scripts: { start: "node Program2.js" } }),
      "program2/Program2.js": "console.log('hello 2');\n",
    });
    const out = await runFullCdas("axis2-node", root);
    expect(out.status).toBe("EXECUTED");
    expect(out.executionComplete).toBe(true);
    expect(out.commands.length).toBeGreaterThanOrEqual(6);
    expect(out.commands.every(c => c.outcome === "EXITED" && c.exit_code === 0)).toBe(true);
    expect(out.incompleteLines).toEqual([]);
  }, TEST_TIMEOUT_MS);

  it("executes zero-dependency multi-subproject Python with pyproject.toml", async () => {
    const root = fixtureRepo({
      "program1/pyproject.toml": "[project]\nname = 'sample1'\nversion = '0.1.0'\nrequires-python = '>=3.10'\n",
      "program1/Program1.py": "print('hello 1')\n",
      "program2/pyproject.toml": "[project]\nname = 'sample2'\nversion = '0.1.0'\nrequires-python = '>=3.10'\n",
      "program2/Program2.py": "print('hello 2')\n",
    });
    const out = await runFullCdas("axis2-python", root);
    expect(out.status).toBe("EXECUTED");
    expect(out.executionComplete).toBe(true);
    expect(out.commands.length).toBeGreaterThanOrEqual(6);
    expect(out.commands.every(c => c.outcome === "EXITED" && c.exit_code === 0)).toBe(true);
    expect(out.incompleteLines).toEqual([]);
  }, TEST_TIMEOUT_MS);

  it("executes zero-NuGet multi-subproject C# console apps", async () => {
    const csproj = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>\n';
    const root = fixtureRepo({
      "program1/Sample.csproj": csproj,
      "program1/Program1.cs": 'Console.WriteLine("hello 1");\n',
      "program2/Sample.csproj": csproj,
      "program2/Program2.cs": 'Console.WriteLine("hello 2");\n',
    });
    const out = await runFullCdas("axis2-csharp", root);
    expect(out.status).toBe("EXECUTED");
    expect(out.executionComplete).toBe(true);
    expect(out.commands.length).toBe(4);
    expect(out.commands.every(c => c.outcome === "EXITED" && c.exit_code === 0)).toBe(true);
    expect(out.incompleteLines).toEqual([]);
  }, TEST_TIMEOUT_MS);

  it("executes valid multi-subproject ASP.NET Web APIs and runs live HTTP adversarial checks", async () => {
    const validCsproj = '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup></Project>\n';
    const root = fixtureRepo({
      "program1/Sample.csproj": validCsproj,
      "program1/Program1.cs": 'var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/hello", () => "ok");\napp.Run();\n',
      "program2/Sample.csproj": validCsproj,
      "program2/Program2.cs": 'var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/health", () => "ok");\napp.Run();\n',
    });
    const out = await runFullCdas("axis2-aspnet-valid", root);
    expect(out.status).toBe("EXECUTED");
    expect(out.executionComplete).toBe(true);
    expect(out.commands.length).toBe(4);
    expect(out.commands.every(c => c.outcome === "EXITED" && c.exit_code === 0)).toBe(true);
    expect(out.incompleteLines).toEqual([]);
  }, TEST_TIMEOUT_MS);

  it("reports honest EXECUTION_FAILED in bounded time on broken ASP.NET without 9x rebuild loops", async () => {
    const brokenCsproj = '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework><Nullable>enable</Nullable></PropertyGroup></Project>\n';
    const root = fixtureRepo({
      "program1/Sample.csproj": brokenCsproj,
      "program1/Program1.cs": 'var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/hello", () => "ok");\napp.Run();\n',
    });
    const out = await runFullCdas("axis2-aspnet-broken", root);
    expect(out.status).toBe("EXECUTION_FAILED");
    expect(out.commands.some(c => c.outcome === "EXITED" && c.exit_code !== 0)).toBe(true);
    // Must complete well under the old 26-minute 9x-rebuild loop.
    expect(out.elapsedMs).toBeLessThan(10 * 60_000);
  }, TEST_TIMEOUT_MS);

  it("executes minimal multi-subproject C++ CMake apps", async () => {
    const root = fixtureRepo({
      "program1/CMakeLists.txt": "cmake_minimum_required(VERSION 3.15)\nproject(sample1 LANGUAGES CXX)\nadd_executable(sample1 Program1.cpp)\nset_property(TARGET sample1 PROPERTY CXX_STANDARD 17)\n",
      "program1/Program1.cpp": "#include <iostream>\nint main(){std::cout<<1<<'\\n';return 0;}\n",
      "program2/CMakeLists.txt": "cmake_minimum_required(VERSION 3.15)\nproject(sample2 LANGUAGES CXX)\nadd_executable(sample2 Program2.cpp)\nset_property(TARGET sample2 PROPERTY CXX_STANDARD 17)\n",
      "program2/Program2.cpp": "#include <iostream>\nint main(){std::cout<<2<<'\\n';return 0;}\n",
    });
    const out = await runFullCdas("axis2-cpp", root);
    expect(out.status).toBe("EXECUTED");
    expect(out.executionComplete).toBe(true);
    expect(out.commands.length).toBe(4);
    expect(out.commands.every(c => c.outcome === "EXITED" && c.exit_code === 0)).toBe(true);
    expect(out.incompleteLines).toEqual([]);
  }, TEST_TIMEOUT_MS);
});
