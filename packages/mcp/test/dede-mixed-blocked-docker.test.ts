import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ENV_DEFAULTS } from "@cdas/runner";
import { expect, it } from "vitest";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import type { EnvironmentExecutionResult } from "../src/environment-execution.js";

it.skipIf(process.env.CDAS_INTEGRATION !== "1")("runs the independent npm unit when the CMake producer and its .NET consumer are blocked", async () => {
  const root = fixtureRepo({
    "producer/CMakeLists.txt": "cmake_minimum_required(VERSION 99.0)\nproject(producer LANGUAGES CXX)\nadd_executable(asset main.cpp)\n",
    "producer/main.cpp": "int main() { return 0; }",
    "consumer/Consumer.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><CdasArtifactReference Project="../producer/CMakeLists.txt" Path="../producer/build/asset" /></ItemGroup></Project>',
    "consumer/Consumer.cs": "public class Consumer {}",
    "apps/independent/package.json": JSON.stringify({ name: "independent", engines: { node: ENV_DEFAULTS.node.version }, scripts: { build: "node build.cjs", test: "node --test --test-reporter=tap check.test.cjs" } }),
    "apps/independent/package-lock.json": JSON.stringify({ name: "independent", lockfileVersion: 3, packages: { "": { name: "independent", engines: { node: ENV_DEFAULTS.node.version } } } }),
    "apps/independent/build.cjs": "require('node:fs').writeFileSync('built.txt', 'fixture');",
    "apps/independent/check.test.cjs": "require('node:test').test('built fixture', () => require('node:assert/strict').equal(require('node:fs').readFileSync('built.txt', 'utf8'), 'fixture'));",
  });
  const config = testTempPath(import.meta.url, "mixed-config.json");
  writeFileSync(config, JSON.stringify({ schema: "cdas.config.v1", memory_dir: testTempPath(import.meta.url, "mixed-memory"),
    setup: { downloads: "never", toolchain_updates: "off" } }));
  const client = new Client({ name: "cdas-mixed-fixture", version: "1" });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: [join(import.meta.dirname, "../dist/main.js"), "--config", config],
    env: Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
  }));
  try {
    const response = await client.callTool({ name: "cdas_test", arguments: { root, authorize: true } }, undefined, { timeout: 900_000 });
    const content = response.content as Array<{ text: string }>;
    const result = JSON.parse(content[0]!.text) as EnvironmentExecutionResult;
    expect(response.isError).toBe(true);
    const nodePart = result.environment_parts?.find(part => part.image_progress?.unit_ids.includes("node:apps/independent/package.json"));
    const document = nodePart?.initial ? JSON.parse(readFileSync(nodePart.initial, "utf8")).document : undefined;
    const execution = document?.plan.execution;
    expect(document?.profile.projects).toHaveLength(3);
    expect(document?.profile.discovery.relationships).toEqual(expect.arrayContaining([expect.objectContaining({
      kind: "artifact", resolution: { status: "available", value: "cmake:producer/CMakeLists.txt" },
    })]));
    expect(nodePart?.status, JSON.stringify({ groups: execution?.groups, actions: execution?.actions, commands: result.commands.map(command => ({ outcome: command.outcome, reasons: command.reasons })) })).toBe("EXECUTED");
    expect(result.commands.some(command => command.purpose === "build" && command.exit_code === 0)).toBe(true);
    expect(result.commands.some(command => command.purpose === "test" && command.exit_code === 0)).toBe(true);
    expect(result.commands.every(command => !/dotnet/.test(command.command))).toBe(true);
    const reportPath = content.find(item => item.text.startsWith("CDAS report: "))?.text.slice("CDAS report: ".length);
    expect(reportPath).toBeTruthy();
    const report = readFileSync(reportPath!, "utf8");
    expect(report).toContain("Required producer cmake:producer/CMakeLists.txt");
    expect(report).toContain("COMMANDS_RECORDED");
    expect(report).toContain("npm --prefix apps/independent test");
    expect(readFileSync(result.run_manifest!.path, "utf8")).toContain(document.profile.sourceDigest);
  } finally { await client.close(); }
}, 960_000);
