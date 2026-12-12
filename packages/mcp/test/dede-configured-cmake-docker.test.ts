import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { fixtureRepo } from "../../store/test/helpers.js";
import { environmentExecutionTool, type EnvironmentExecutionResult } from "../src/environment-execution.js";
import { traceDataflowTool } from "../src/dataflow.js";
import { buildReport } from "../src/report-builder.js";
import { withReviewExport } from "./dede-test-context.js";

// Stage 15 allows up to six hours; keep Vitest above that plus review overhead.
const INTEGRATION_TIMEOUT_MS = 6 * 60 * 60_000 + 30 * 60_000;

it.skipIf(process.env.CDAS_INTEGRATION !== "1").each(["none", "selected platform source", "enabled optional target"])("records configured source membership and Clang coverage with missing %s", async (missing) => {
  const root = fixtureRepo({
    "native/CMakeLists.txt": [
      "cmake_minimum_required(VERSION 3.20)", "project(configured LANGUAGES CXX)", "set(CMAKE_CXX_STANDARD 17)",
      "find_package(Threads MODULE REQUIRED)", "add_executable(check main.cpp)", "target_link_libraries(check PRIVATE Threads::Threads)",
      "if(UNIX)", "target_sources(check PRIVATE linux.cpp)", "else()", "target_sources(check PRIVATE windows.cpp)", "endif()",
      'option(BUILD_EXPERIMENT "Build the experimental tool" OFF)',
      "if(BUILD_EXPERIMENT)", "add_executable(experiment ../experiments/optional.cpp)", "endif()",
      "enable_testing()", "add_test(NAME check COMMAND check)",
    ].join("\n"),
    ...(missing === "selected platform source" ? {} : { "native/CMakePresets.json": JSON.stringify({
      version: 3,
      configurePresets: [{ name: "cdas", generator: "Unix Makefiles", binaryDir: "${sourceDir}/build/review", cacheVariables: { BUILD_EXPERIMENT: missing === "enabled optional target" } }],
      buildPresets: [{ name: "review-build", configurePreset: "cdas", targets: ["check"] }],
      testPresets: [{ name: "review-tests", configurePreset: "cdas", output: { outputOnFailure: true } }],
    }) }),
    "native/main.cpp": "int platform(); int main() { return platform() == 42 ? 0 : 1; }",
    ...(missing === "selected platform source" ? {} : { "native/linux.cpp": "int platform() { return 42; }" }),
    "native/windows.cpp": "int platform() { return 7; }",
  });
  await withReviewExport(root, async () => {
    const answer = await environmentExecutionTool("test", { root, authorize: true, approveDownload: true, downloads: "registry_only" });
    const result = JSON.parse(answer.text) as EnvironmentExecutionResult;
    const context = result.cmake_configurations?.[0];
    const report = buildReport("configured", root, [{ tool: "cdas_test", args: {}, ms: 0, text: answer.text, isError: !answer.ok }]);
    if (missing !== "none") {
      expect(context?.status, answer.text).toBe("CONFIGURE_FAILED");
      expect(result.commands.some(command => command.purpose === "build" && command.outcome === "EXITED")).toBe(false);
      expect(report).toContain("Cannot find source file");
      expect(report).toContain(missing === "enabled optional target" ? "../experiments/optional.cpp" : "linux.cpp");
    } else {
      expect(result.status, JSON.stringify({ reasons: result.reasons, cmake: result.cmake_configurations })).toBe("EXECUTED");
      expect(context?.status, JSON.stringify(context)).toBe("OBSERVED");
      expect(context?.command).toContain("--preset cdas");
      expect(result.commands.map(command => command.command)).toEqual(expect.arrayContaining(["cmake --build --preset review-build", "ctest --preset review-tests"]));
      expect(context?.configurations?.[0]?.targets.map(target => target.name)).not.toContain("experiment");
      expect(context?.configurations?.[0]?.targets.find(target => target.name === "check")?.sources).toEqual(expect.arrayContaining([
        { path: "native/main.cpp", ownership: "BOUND_SOURCE" }, { path: "native/linux.cpp", ownership: "BOUND_SOURCE" },
      ]));
      expect(context?.configurations?.[0]?.targets.find(target => target.name === "check")?.sources.some(source => source.path === "native/windows.cpp")).toBe(false);
      expect(context?.compilation?.semantic, JSON.stringify(context?.compilation)).toMatchObject({
        status: "PROCESSED", analyzer: expect.stringContaining("clang-check"), processed: ["native/main.cpp", "native/linux.cpp"],
      });
      expect(context?.native_capabilities).toContainEqual({ name: "Threads", status: "CONFIGURE_SATISFIED", manifest: "native/CMakeLists.txt" });
      const dataflow = JSON.parse((await traceDataflowTool({ root })).text);
      expect(dataflow.configuration_evidence).toMatchObject({
        status: "AVAILABLE", manifest_digest: result.run_manifest?.digest,
        evidence: [expect.objectContaining({ status: "OBSERVED", translation_units_checked: ["native/main.cpp", "native/linux.cpp"], digest: expect.stringMatching(/^sha256:/) })],
      });
      const invalid = JSON.parse((await traceDataflowTool({ root, run_manifest: { ...result.run_manifest!, digest: "sha256:" + "0".repeat(64) } })).text);
      expect(invalid.configuration_evidence.status).toBe("INVALID_EXECUTION_EVIDENCE");
      expect(report).toContain("C++ semantic coverage: PROCESSED");
      expect(report).toContain("Native capability Threads: CONFIGURE_SATISFIED");
    }
  });
}, INTEGRATION_TIMEOUT_MS);

it.skipIf(process.env.CDAS_INTEGRATION !== "1")("executes a selected project-declared CMake preset in Docker", async () => {
  const cmakeRoot = fixtureRepo({
    "native/CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(preset_demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 17)\nadd_executable(app main.cpp)\nenable_testing()\nadd_test(NAME app COMMAND app)\n",
    "native/CMakePresets.json": JSON.stringify({
      version: 3,
      configurePresets: [
        { name: "base", hidden: true, generator: "Unix Makefiles" },
        { name: "linux-debug", inherits: "base", binaryDir: "${sourceDir}/build/debug", cacheVariables: { CMAKE_BUILD_TYPE: "Debug" } },
        { name: "linux-release", inherits: "base", binaryDir: "${sourceDir}/build/release", cacheVariables: { CMAKE_BUILD_TYPE: "Release" } },
      ],
      buildPresets: [{ name: "linux-release", configurePreset: "linux-release" }],
      testPresets: [{ name: "linux-release", configurePreset: "linux-release", output: { outputOnFailure: true } }],
    }),
    "native/main.cpp": "int main() { return 0; }\n",
  });
  await withReviewExport(cmakeRoot, async () => {
    const started = Date.now();
    const answer = await environmentExecutionTool("test", { root: cmakeRoot, authorize: true, approveDownload: true, downloads: "registry_only", cmakePreset: "linux-release" });
    const result = JSON.parse(answer.text) as EnvironmentExecutionResult;
    const evidence = process.env.CDAS_INTEGRATION_EVIDENCE;
    if (evidence) {
      mkdirSync(evidence, { recursive: true });
      writeFileSync(join(evidence, "cmake-preset-response.json"), JSON.stringify(result, null, 2));
      writeFileSync(join(evidence, "cmake-preset-timing.json"), JSON.stringify({ elapsedMs: Date.now() - started }, null, 2));
      const manifestPath = result.run_manifest?.path;
      if (manifestPath) writeFileSync(join(evidence, "cmake-preset-run-manifest-path.txt"), `${manifestPath}\n`);
    }
    expect(result.status, answer.text).toBe("EXECUTED");
    expect(result.cmake_configurations?.[0]?.command).toContain("--preset linux-release");
  });

}, INTEGRATION_TIMEOUT_MS);

it.skipIf(process.env.CDAS_INTEGRATION !== "1")("executes a GNU Make C++ build in Docker", async () => {
  const makeRoot = fixtureRepo({
    "native/Makefile": "CXX := g++\nCXXFLAGS := -std=c++17 -Wall\nall: check\ncheck: main.cpp\n\t$(CXX) $(CXXFLAGS) -o check main.cpp\ntest: check\n\t./check\n",
    "native/main.cpp": "int main() { return 0; }\n",
    "scripts/helper.py": "assert True\n",
  });
  await withReviewExport(makeRoot, async () => {
    const started = Date.now();
    const answer = await environmentExecutionTool("test", { root: makeRoot, authorize: true, approveDownload: true, downloads: "registry_only" });
    const result = JSON.parse(answer.text) as EnvironmentExecutionResult;
    const evidence = process.env.CDAS_INTEGRATION_EVIDENCE;
    if (evidence) {
      mkdirSync(evidence, { recursive: true });
      writeFileSync(join(evidence, "make-response.json"), JSON.stringify(result, null, 2));
      writeFileSync(join(evidence, "make-timing.json"), JSON.stringify({ elapsedMs: Date.now() - started }, null, 2));
      const manifestPath = result.run_manifest?.path;
      if (manifestPath) writeFileSync(join(evidence, "make-run-manifest-path.txt"), `${manifestPath}\n`);
    }
    expect(result.status, answer.text).toBe("EXECUTED");
    expect(result.commands.map(c => c.command)).toEqual([
      "node .cdas-tools/audit_cdas_cpp_makefile.mjs native --allow-make --full",
      "make -C native",
      "make -C native test",
    ]);
  });
}, INTEGRATION_TIMEOUT_MS);
