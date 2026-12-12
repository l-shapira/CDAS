import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it, type TestContext } from "vitest";
import { adaptLinuxCmake } from "../src/cmake-container.js";
import { discoverDocker, discoverEnvironment, dockerExec, dockerReadiness, isPlaceholderTestScript, recordNotTested, resolveEnvironment, PYTHON_IMAGES, type EnvRecipeV1, type EnvResolution } from "@cdas/runner";
import { buildReviewerTestDirections, databaseRunDataDirectory, environmentDependencyInstallBlockers, environmentExecutionTool as runEnvironmentExecutionTool, inferCmakeManifest, parseStage15Command, planCommands, planTestHarness, unitsDependingOn, writeTestHarness } from "../src/environment-execution.js";
import { testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, dedePolicyIdentity, withDedeReview } from "../src/dede.js";
import { resolveCacheRoot } from "../src/cache-root.js";
import { shouldProbeWindowsContainment } from "../src/environment-windows.js";
import { withReviewExport } from "./dede-test-context.js";

const environmentExecutionTool: typeof runEnvironmentExecutionTool = (action, args) => withReviewExport(args.root, () => runEnvironmentExecutionTool(action, args));

// Fixtures are written under a dedicated OS temp folder through testTempPath; no drive or parent-workspace path is assumed.
const FIXTURE_ROOT = testTempPath(import.meta.url, "fixtures-9-2");

function fixture(name: string, files: Record<string, string>): string {
  const dir = join(FIXTURE_ROOT, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  for (const [rel, text] of Object.entries(files)) {
    const file = join(dir, ...rel.split("/"));
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
  }
  return dir;
}

/** The container OS the Docker daemon runs ("linux" or "windows"), or null when Docker cannot be reached. */
let dockerNote = "";
async function dockerContainerOs(): Promise<string | null> {
  const cli = discoverDocker();
  // The shared readiness (one 300 s deadline for the whole run) replaces the independent 30 s probe this file used to make.
  const r = await dockerReadiness(cli);
  if (r.state !== "AVAILABLE" || r.ready !== true) {
    recordNotTested({ reason: r.state === "UNAVAILABLE" ? "DOCKER_UNAVAILABLE" : r.state === "CHECK_ERROR" ? "DOCKER_CHECK_ERROR" : "DOCKER_NOT_READY", detail: r.reason });
    dockerNote = r.reason;
    return null;
  }
  // The daemon answered; one `docker info` call. If it fails now, that is its own NOT_PERFORMED result, never a silent null.
  const o = await dockerExec(cli, ["info", "--format", "{{.OSType}}"], 30_000);
  if (!o.ok || o.stdout.trim() === "") {
    dockerNote = `docker info failed after the daemon answered: ${o.stderr.split(/\r?\n/)[0] || `exit ${String(o.code)}`}`;
    recordNotTested({ reason: "DOCKER_INFO_FAILED", detail: dockerNote });
    return null;
  }
  return o.stdout.trim();
}

// Tests that build an image use the Node and Python Linux images, so they need Docker in Linux-container mode.
const DOCKER_OS = await dockerContainerOs();
const linuxDockerTest = (name: string, fn: (context: TestContext) => Promise<void>, timeout = 600_000) => (DOCKER_OS === "linux" ? it : it.skip)(name, fn, timeout);
if (DOCKER_OS !== "linux") {
  console.warn(`[environment-execution.test] ${DOCKER_OS === null ? `Docker is not reachable (${dockerNote})` : `Docker is in "${DOCKER_OS}" container mode`}: the image-build tests are skipped (they need Linux containers). Switch Docker to Linux containers to run them.`);
}

describe("per-run database scratch", () => {
  it("keeps database state outside the reviewed workspace and isolates concurrent runs", () => {
    const workspace = join(FIXTURE_ROOT, "run-a", "workspace");
    const first = databaseRunDataDirectory(workspace, "a".repeat(64), "11111111-1111-4111-8111-111111111111");
    const second = databaseRunDataDirectory(workspace, "a".repeat(64), "22222222-2222-4222-8222-222222222222");
    expect(dirname(first)).toBe(dirname(workspace));
    expect(first).not.toBe(workspace);
    expect(second).not.toBe(first);
    expect(first).toContain("db-data-aaaaaaaaaaaaaaaa-");
  });

  it("rejects malformed recipe and run identifiers before creating a host bind source", () => {
    expect(() => databaseRunDataDirectory(join(FIXTURE_ROOT, "workspace"), "../escape", "11111111-1111-4111-8111-111111111111")).toThrow();
    expect(() => databaseRunDataDirectory(join(FIXTURE_ROOT, "workspace"), "a".repeat(64), "shared")).toThrow();
  });
});

describe("Stage 15 command routing", () => {
  it("does not probe Windows-container support for Linux-only projects", () => {
    const resolution = (files: Record<string, string>) => {
      const read = (path: string) => files[path] ?? null;
      return resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read }), read);
    };
    expect(shouldProbeWindowsContainment(resolution({
      "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(sample LANGUAGES CXX)\nadd_executable(sample main.cpp)\n",
      "main.cpp": "int main() { return 0; }\n",
    }))).toBe(false);
    expect(shouldProbeWindowsContainment(resolution({
      "App.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0-windows</TargetFramework></PropertyGroup></Project>",
    }))).toBe(true);
  });

  it("parses only exact resolver-owned commands into argument arrays", () => {
    expect(parseStage15Command("npm run build")).toEqual({ executable: "npm", args: ["run", "build"], text: "npm run build" });
    expect(parseStage15Command("node .cdas-test-harness.cjs")).toEqual({ executable: "node", args: [".cdas-test-harness.cjs"], text: "node .cdas-test-harness.cjs" });
    expect(parseStage15Command("dotnet test --no-build --no-restore")?.args).toEqual(["test", "--no-build", "--no-restore"]);
    expect(parseStage15Command("ctest --test-dir build --output-on-failure")?.executable).toBe("ctest");
  });

  it("rejects shell syntax, arbitrary programs, and altered resolver commands", () => {
    for (const input of ["npm test; whoami", "sh -c 'npm test'", "npm install", "dotnet test --no-restore", "cmake -E env X=1"])
      expect(parseStage15Command(input)).toBeNull();
  });

  it("does not block .NET, Node or C++ execution, because offline NuGet staging and installed-package copying exist", () => {
    const recipe = { ecosystems: [
      { name: "dotnet", requirements: [{ component: "target-framework", version: "net8.0" }], packageSets: [{ projectIdentity: "packages.lock.json", packages: [{ name: "x" }] }] },
      { name: "node", requirements: [], packageSets: [{ projectIdentity: "package-lock.json", packages: [{ name: "y" }] }] },
      { name: "cpp", requirements: [], packageSets: [] },
    ] };
    expect(environmentDependencyInstallBlockers(recipe as unknown as EnvRecipeV1)).toEqual([]);
  });

  it("still blocks an ecosystem with locked packages and no offline installation layer", () => {
    const recipe = { ecosystems: [{ name: "ruby", requirements: [], packageSets: [{ projectIdentity: "Gemfile.lock", packages: [{ name: "z" }] }] }] };
    expect(environmentDependencyInstallBlockers(recipe as unknown as EnvRecipeV1)).toEqual(["ruby:Gemfile.lock is locked but its offline installation layer is not implemented"]);
  });

  it("routes multi-unit commands across root and nested package units without shell interpolation", () => {
    const resolution = {
      schema: "cdas.env_resolution.v2",
      units: [
        { id: "node:package.json", ecosystem: "node", dir: "", manifest: "package.json", status: "RESOLVED", components: [], dependencies: { status: "EVIDENCE_AVAILABLE", lockfiles: ["package-lock.json"], reasons: [] }, commands: { build: ["npm run build"], test: ["npm test"] }, limitations: [] },
        { id: "node:mcp-http/package.json", ecosystem: "node", dir: "mcp-http", manifest: "mcp-http/package.json", status: "RESOLVED", components: [], dependencies: { status: "EVIDENCE_AVAILABLE", lockfiles: ["mcp-http/package-lock.json"], reasons: [] }, commands: { build: ["npm run build"], test: [] }, limitations: [] },
      ],
      problems: [],
    } as unknown as EnvResolution;
    const buildPlan = planCommands(resolution, "build");
    expect(buildPlan.reasons).toEqual([]);
    expect(buildPlan.commands.map((c) => c.text)).toEqual(["npm run build", "npm --prefix mcp-http run build"]);
  });

  it("never treats a missing or placeholder scripts.test as a test pass, emits reviewer follow-up directions, and plans a CDAS test harness when testable targets exist", () => {
    expect(isPlaceholderTestScript('echo "Error: no test specified" && exit 1')).toBe(true);
    expect(isPlaceholderTestScript("true")).toBe(true);
    expect(isPlaceholderTestScript("vitest run")).toBe(false);

    const files: Record<string, string> = {
      "package.json": JSON.stringify({
        name: "seo-mcp-sample",
        version: "1.0.0",
        scripts: {
          build: "tsc",
          test: 'echo "Error: no test specified" && exit 1',
        },
      }),
      "package-lock.json": JSON.stringify({ name: "seo-mcp-sample", lockfileVersion: 3, packages: { "": { name: "seo-mcp-sample", version: "1.0.0" } } }),
      "test-smoke.js": "console.log('smoke ok');\n",
      "src/parser.ts": "export function parsePage() { return {}; }\n",
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files), read: (p) => files[p]! });
    const resolution = resolveEnvironment(discovery, (p) => files[p] ?? null);
    expect(resolution.units[0]!.commands.test).toEqual([]);
    expect(resolution.units[0]!.limitations.some((l) => l.includes("placeholder scripts.test"))).toBe(true);

    const directions = buildReviewerTestDirections(resolution);
    expect(directions.some((d) => d.includes("Do not treat a missing or placeholder test script"))).toBe(true);
    expect(directions.some((d) => d.includes("Inspect the project structure"))).toBe(true);
    expect(directions.some((d) => d.includes("Create or run an appropriate test harness"))).toBe(true);

    const harness = planTestHarness(resolution, Object.keys(files));
    expect(harness).toEqual({
      generated: true,
      harness_path: ".cdas-test-harness.cjs",
      discovered_runners: ["test-smoke.js"],
      inspected_modules: ["dist/parser.js"],
    });

    const testPlan = planCommands(resolution, "test", Object.keys(files));
    expect(testPlan.commands.map((c) => c.text)).toEqual(["npm run build", "node .cdas-test-harness.cjs"]);
    expect(testPlan.harness).toEqual(harness);
  });
});

describe("9.2 Part 1 harness synthesis and no-code early exit", () => {
  it("empty folder and docs-only folder: cdas_test and cdas_build return NOT_APPLICABLE with exact reason", async () => {
    const emptyDir = fixture("5-no-code", {});
    const docsDir = fixture("docs-only", { "README.md": "# Docs\n", "guide.txt": "Read me.\n" });

    const emptyTest = JSON.parse((await environmentExecutionTool("test", { root: emptyDir })).text);
    expect(emptyTest.status).toBe("NOT_APPLICABLE");
    expect(emptyTest.reasons).toEqual(["No codebase to test supplied"]);

    const emptyBuild = JSON.parse((await environmentExecutionTool("build", { root: emptyDir })).text);
    expect(emptyBuild.status).toBe("NOT_APPLICABLE");
    expect(emptyBuild.reasons).toEqual(["No codebase to build supplied"]);

    const docsTest = JSON.parse((await environmentExecutionTool("test", { root: docsDir })).text);
    expect(docsTest.status).toBe("NOT_APPLICABLE");
    expect(docsTest.reasons).toEqual(["No codebase to test supplied"]);

    const docsBuild = JSON.parse((await environmentExecutionTool("build", { root: docsDir })).text);
    expect(docsBuild.status).toBe("NOT_APPLICABLE");
    expect(docsBuild.reasons).toEqual(["No codebase to build supplied"]);
  });

  it("shell-only folder (deploy.sh): returns neither message", async () => {
    const shellDir = fixture("shell-only", { "deploy.sh": "#!/bin/sh\necho deploy\n" });
    const shellTest = JSON.parse((await environmentExecutionTool("test", { root: shellDir })).text);
    expect(shellTest.reasons.some((r: string) => r.includes("No codebase to test supplied"))).toBe(false);

    const shellBuild = JSON.parse((await environmentExecutionTool("build", { root: shellDir })).text);
    expect(shellBuild.reasons.some((r: string) => r.includes("No codebase to build supplied"))).toBe(false);
  });

  linuxDockerTest("app.js alone: inferred Node unit plans a harness and waits for approval", async () => {
    const appDir = fixture("one-file-code", { "app.js": "console.log('app ok');\n" });
    const discovery = discoverEnvironment({ paths: ["app.js"], read: () => "console.log(1);" });
    const inferredUnit = discovery.units.find((u) => u.ecosystem === "node");
    expect(inferredUnit?.manifest).toBe("(inferred)");

    const res = JSON.parse((await environmentExecutionTool("test", { root: appDir })).text);
    expect(res.status, JSON.stringify(res)).toBe("AWAITING_APPROVAL");
    expect(res.reasons.join(" ")).toContain("Permission Required");
    expect(res.commands).toEqual([]);
    expect(res.test_harness?.harness_path).toBe(".cdas-test-harness.cjs");
  });

  linuxDockerTest("single-file Node project completes a fresh authorized image build and harness run", async () => {
    const nodeDir = fixture("authorized-node-smoke", { "app.js": "module.exports = { add: (a, b) => a + b };\n" });
    const res = JSON.parse((await environmentExecutionTool("test", { root: nodeDir, authorize: true, downloads: "registry_only", runBudgetMs: 20 * 60_000 })).text);
    if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
      const destination = join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "authorized-node-smoke"); mkdirSync(destination, { recursive: true });
      writeFileSync(join(destination, "response.json"), JSON.stringify(res, null, 2));
      if (res.environment_specification?.final) cpSync(dirname(res.environment_specification.final), join(destination, "bundle"), { recursive: true });
    }
    expect(res.status, JSON.stringify(res)).toBe("EXECUTED");
    expect(res.commands.length).toBeGreaterThan(0);
    expect(["IMAGE_VERIFIED", "COMMANDS_RECORDED"]).toContain(res.image_progress?.decision);
    expect(res.commands.every((command: { exit_code: number | null }) => command.exit_code === 0)).toBe(true);
    expect(res.run_manifest?.executionComplete).toBe(true);
    expect(res.run_manifest?.runtimeCoverage?.some((coverage: { completedChecks: number; status: string }) => coverage.completedChecks > 0 && coverage.status === "OBSERVED_VERIFICATION_CHECKS")).toBe(true);
  }, 25 * 60_000);

  linuxDockerTest("calculator.py alone, no pin file: inferred Python unit, latest approved image, version_not_specified, .cdas-test-harness.py, AWAITING_APPROVAL", async () => {
    const barePyDir = fixture("bare-py", { "calculator.py": "def add(a, b): return a + b\n" });
    const discovery = discoverEnvironment({ paths: ["calculator.py"], read: () => "def add(a, b): return a + b\n" });
    const inferredUnit = discovery.units.find((u) => u.ecosystem === "python");
    expect(inferredUnit?.manifest).toBe("(inferred)");

    const resolution = resolveEnvironment(discovery, () => null);
    const pyComp = resolution.units[0]?.components.find((c) => c.name === "python");
    const latestImage = PYTHON_IMAGES[PYTHON_IMAGES.length - 1]!;
    expect(pyComp?.version).toBe(latestImage.python);
    expect(pyComp?.reasons.some((r) => r.includes("version_not_specified"))).toBe(true);

    const harness = planTestHarness(resolution, ["calculator.py", "tests/test_core.py", "scripts/test_harness.py", "dist/test_bin.py"]);
    expect(harness?.harness_path).toBe(".cdas-test-harness.py");
    expect(harness?.discovered_runners).toEqual(["tests/test_core.py"]);
    expect(harness?.inspected_modules).toEqual(["calculator.py"]);

    const res = JSON.parse((await environmentExecutionTool("test", { root: barePyDir })).text);
    expect(res.status).toBe("AWAITING_APPROVAL");
    expect(res.test_harness?.harness_path).toBe(".cdas-test-harness.py");
  });

  linuxDockerTest("Node lib/*.js, no build, no test script: .cdas-test-harness.cjs, AWAITING_APPROVAL", async () => {
    const nodeLibDir = fixture("1-node-lib", {
      "package.json": JSON.stringify({ name: "node-lib", version: "1.0.0", main: "lib/index.js" }, null, 2),
      "lib/index.js": "module.exports = { add: (a, b) => a + b };\n",
      "lib/math.js": "module.exports = { add: (a, b) => a + b };\n",
    });
    const res = JSON.parse((await environmentExecutionTool("test", { root: nodeLibDir })).text);
    expect(res.status).toBe("AWAITING_APPROVAL");
    expect(res.test_harness?.harness_path).toBe(".cdas-test-harness.cjs");
  });

  linuxDockerTest("Node monorepo, sub-package packages/subpkg/src/*.js, no test script: the module path carries the prefix, AWAITING_APPROVAL", async () => {
    const monorepoDir = fixture("2-node-monorepo", {
      "package.json": JSON.stringify({ name: "monorepo", private: true, workspaces: ["packages/*"] }, null, 2),
      "packages/subpkg/package.json": JSON.stringify({ name: "subpkg", version: "1.0.0", main: "src/index.js" }, null, 2),
      "packages/subpkg/src/index.js": "module.exports = { greet: () => 'hello' };\n",
      "packages/subpkg/src/util.js": "module.exports = { greet: () => \"hello\" };\n",
    });
    const res = JSON.parse((await environmentExecutionTool("test", { root: monorepoDir })).text);
    expect(res.status, JSON.stringify(res)).toBe("AWAITING_APPROVAL");
    expect(res.test_harness?.harness_path).toBe(".cdas-test-harness.cjs");
    expect(res.test_harness?.inspected_modules.some((m: string) => m.startsWith("packages/subpkg/"))).toBe(true);
  });

  linuxDockerTest("Python top-level calculator.py with .python-version pin and Python src/pkg/util.py with pin: .cdas-test-harness.py, AWAITING_APPROVAL", async () => {
    const toplevelDir = fixture("py-pin", { ".python-version": "3.12\n", "calculator.py": "def add(a, b):\n    return a + b\n" });
    const srcDir = fixture("4-py-src", {
      ".python-version": "3.12\n",
      "pyproject.toml": "[project]\nname = 'pkg'\nversion = '0.1.0'\n",
      "src/pkg/__init__.py": "",
      "src/pkg/util.py": "def multiply(x, y):\n    return x * y\n",
    });

    const toplevelRes = JSON.parse((await environmentExecutionTool("test", { root: toplevelDir })).text);
    expect(toplevelRes.status, JSON.stringify(toplevelRes)).toBe("AWAITING_APPROVAL");
    expect(toplevelRes.test_harness?.harness_path).toBe(".cdas-test-harness.py");

    const srcRes = JSON.parse((await environmentExecutionTool("test", { root: srcDir })).text);
    expect(srcRes.status, JSON.stringify(srcRes)).toBe("AWAITING_APPROVAL");
    expect(srcRes.test_harness?.harness_path).toBe(".cdas-test-harness.py");
  });

  it("Python folder with only tests/test_x.py and setup.py: assert exact runner and module lists", () => {
    const paths = ["setup.py", "tests/test_x.py"];
    const resolution = {
      schema: "cdas.env_resolution.v2",
      units: [
        {
          id: "python:setup.py",
          ecosystem: "python",
          dir: "",
          manifest: "setup.py",
          status: "RESOLVED",
          components: [],
          dependencies: { status: "EVIDENCE_AVAILABLE", lockfiles: [], reasons: [] },
          commands: { build: [], test: [] },
          limitations: [],
        },
      ],
      problems: [],
    } as unknown as EnvResolution;

    const harness = planTestHarness(resolution, paths);
    expect(harness).toEqual({
      generated: true,
      harness_path: ".cdas-test-harness.py",
      discovered_runners: ["tests/test_x.py"],
      inspected_modules: [],
    });
  });

  it("Mixed Node repo, one package with npm test and one without: both its own test command and harness command are planned", () => {
    const paths = ["package.json", "packages/subpkg/package.json", "packages/subpkg/src/util.js"];
    const resolution = {
      schema: "cdas.env_resolution.v2",
      units: [
        {
          id: "node:package.json",
          ecosystem: "node",
          dir: "",
          manifest: "package.json",
          status: "RESOLVED",
          components: [],
          dependencies: { status: "EVIDENCE_AVAILABLE", lockfiles: [], reasons: [] },
          commands: { build: [], test: ["npm test"] },
          limitations: [],
        },
        {
          id: "node:packages/subpkg/package.json",
          ecosystem: "node",
          dir: "packages/subpkg",
          manifest: "packages/subpkg/package.json",
          status: "RESOLVED",
          components: [],
          dependencies: { status: "EVIDENCE_AVAILABLE", lockfiles: [], reasons: [] },
          commands: { build: [], test: [] },
          limitations: [],
        },
      ],
      problems: [],
    } as unknown as EnvResolution;

    const plan = planCommands(resolution, "test", paths);
    const commandTexts = plan.commands.map((c) => c.text);
    expect(commandTexts).toContain("npm test");
    expect(commandTexts).toContain("node .cdas-test-harness.cjs");
  });

  it("relocates staged CMake inputs and adds Linux dependency downloads", () => {
    const path = "engine/CMakeLists.txt";
    const source = [
      '# target_link_libraries(app PRIVATE "E:/SDK/skip.lib")',
      'add_executable(app "E:/checkout/sample/engine/main.cpp")',
      'target_include_directories(app PRIVATE "E:/Program Files/PostgreSQL/18/include" "E:/checkout/sample/third_party/duckdb")',
      'target_link_libraries(app PRIVATE "E:/SDK/libpq.lib" "E:/SDK/duckdb.lib" "E:/SDK/unknown.lib")',
      'add_custom_command(TARGET app POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different',
      '  "E:/SDK/duckdb.dll" "$<TARGET_FILE_DIR:app>/duckdb.dll")',
    ].join("\n");
    const adaptation = adaptLinuxCmake(source, new Set([path, "engine/main.cpp"]), "sample");
    expect(adaptation.source).toContain('add_executable(app "/work/engine/main.cpp")');
    expect(adaptation.source).toContain("find_path(CDAS_LIBPQ_INCLUDE NAMES libpq-fe.h PATH_SUFFIXES postgresql REQUIRED)");
    expect(adaptation.source).toContain('"${CDAS_DUCKDB_INCLUDE}"');
    expect(adaptation.source).toContain('"${CDAS_LIBPQ_LIBRARY}" "${CDAS_DUCKDB_LIBRARY}" "E:/SDK/unknown.lib"');
    expect(adaptation.source).toContain('if(WIN32)\nadd_custom_command(');
    expect(adaptation.source).toContain('duckdb.dll")\nendif()');
    expect(adaptation.unresolved).toEqual(["E:/SDK/unknown.lib"]);
    const paths = [path];
    const read = () => source;
    const resolution = resolveEnvironment(discoverEnvironment({ paths, read }), read);
    const inferred = inferCmakeManifest(resolution, paths, read, adaptation.ports);
    expect(JSON.parse(inferred.manifest!).dependencies).toEqual(["duckdb", "libpq"]);
  });

  it("infers downloads and plans a nested CMake build without a manifest", () => {
    const path = "engine/CMakeLists.txt";
    const source = [
      "find_package(OpenSSL REQUIRED)", "find_package(glfw3 CONFIG REQUIRED)",
      "find_package(Threads REQUIRED)", "find_package(Unknown REQUIRED)",
      "find_package(Boost QUIET)", "# find_package(ZLIB REQUIRED)",
    ].join("\n");
    const resolution = {
      units: [{ id: `cmake:${path}`, ecosystem: "cmake", dependencies: { status: "EVIDENCE_AVAILABLE" },
        commands: { build: ["cmake -S . -B build", "cmake --build build"], test: ["ctest --test-dir build --output-on-failure"] } }],
    } as unknown as EnvResolution;
    const read = (file: string) => file === path ? source : null;
    const inferred = inferCmakeManifest(resolution, [path], read);
    expect(JSON.parse(inferred.manifest!).dependencies).toEqual(["glfw3", "openssl"]);
    expect(inferred.unmapped).toEqual(["Unknown"]);
    expect(inferCmakeManifest(resolution, [path, "engine/vcpkg.json"], read).manifest).toBeNull();
    expect(planCommands(resolution, "test", [path], read).commands.map(({ text }) => text)).toEqual([
      "cmake -S engine -B engine/build",
      "cmake --build engine/build",
      "ctest --test-dir engine/build --output-on-failure",
    ]);
  });

  it("infers vcpkg ImGui backend features from the headers the C++ sources include", () => {
    const cmakePath = "engine/CMakeLists.txt";
    const sourcePath = "engine/src/gui_main.cpp";
    const cmake = "find_package(glfw3 CONFIG REQUIRED)\nfind_package(imgui CONFIG REQUIRED)\n";
    const gui = "#include <imgui_impl_glfw.h>\n#include <imgui_impl_opengl3.h>\n";
    const resolution = { units: [{ id: `cmake:${cmakePath}`, ecosystem: "cmake" }] } as unknown as EnvResolution;
    const read = (file: string) => file === cmakePath ? cmake : file === sourcePath ? gui : null;
    const inferred = inferCmakeManifest(resolution, [cmakePath, sourcePath], read);
    expect(JSON.parse(inferred.manifest!).dependencies).toEqual([
      "glfw3",
      { name: "imgui", features: ["glfw-binding", "opengl3-binding"] },
    ]);
  });

  it("a .csproj that references a .vcxproj is NOT_TESTED.VS_UNAVAILABLE, never built and never a failure", () => {
    const csproj = `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="..\\Native\\Native.vcxproj" /></ItemGroup></Project>`;
    const resolution = {
      units: [{ id: "dotnet:Managed/Managed.csproj", ecosystem: "dotnet", dir: "Managed", manifest: "Managed/Managed.csproj", status: "RESOLVED", components: [],
        dependencies: { status: "EVIDENCE_AVAILABLE", lockfiles: [], reasons: [] }, commands: { build: ["dotnet build --no-restore"], test: [] }, limitations: [] }],
      problems: [],
    } as unknown as EnvResolution;
    const plan = planCommands(resolution, "build", ["Managed/Managed.csproj"], (p) => (p === "Managed/Managed.csproj" ? csproj : null));
    expect(plan.commands).toEqual([]);
    expect(plan.not_tested).toHaveLength(1);
    expect(plan.not_tested![0]!.code).toBe("NOT_TESTED.VS_UNAVAILABLE");
    expect(plan.not_tested![0]!.project).toBe("Managed/Managed.csproj");
    expect(plan.reasons.join(" ")).toContain("NOT_TESTED.VS_UNAVAILABLE");
    // A plain .csproj with no C++ reference is still built.
    const plain = planCommands(resolution, "build", ["Managed/Managed.csproj"], () => `<Project Sdk="Microsoft.NET.Sdk" />`);
    expect(plain.not_tested).toBeUndefined();
    expect(plain.commands.length).toBeGreaterThan(0);
  });

  it("the cdas self-test builds the Roslyn helper into tools/cdas-roslyn/bin; any other repository keeps the plain command", () => {
    const csproj = "tools/cdas-roslyn/CdasRoslyn.csproj";
    const resolution = {
      units: [{ id: `dotnet:${csproj}`, ecosystem: "dotnet", dir: "tools/cdas-roslyn", manifest: csproj, status: "RESOLVED", components: [],
        dependencies: { status: "EVIDENCE_AVAILABLE", lockfiles: [], reasons: [] }, commands: { build: ["dotnet build --no-restore"], test: [] }, limitations: [] }],
      problems: [],
    } as unknown as EnvResolution;
    const uber = (p: string): string | null => (p === "package.json" ? JSON.stringify({ name: "cdas" }) : "<Project Sdk=\"Microsoft.NET.Sdk\" />");
    const other = (p: string): string | null => (p === "package.json" ? JSON.stringify({ name: "other" }) : "<Project Sdk=\"Microsoft.NET.Sdk\" />");
    expect(planCommands(resolution, "build", [csproj], uber).commands.map((c) => c.text)).toEqual([`dotnet build ${csproj} -c Release -o tools/cdas-roslyn/bin --no-restore`]);
    expect(planCommands(resolution, "build", [csproj], other).commands.map((c) => c.text)).toEqual([`dotnet build ${csproj} --no-restore`]);
  });

  it("vacuous-pass guard fires: generated script text contains refusal", () => {
    const tempDir = fixture("vacuous-guard", {});
    writeTestHarness(tempDir, {
      generated: true,
      harness_path: ".cdas-test-harness.cjs",
      discovered_runners: [],
      inspected_modules: [],
    });
    const nodeScript = readFileSync(join(tempDir, ".cdas-test-harness.cjs"), "utf8");
    expect(nodeScript).toContain("Refusing vacuous pass: zero smoke runners or compiled modules were verified.");

    writeTestHarness(tempDir, {
      generated: true,
      harness_path: ".cdas-test-harness.py",
      discovered_runners: [],
      inspected_modules: [],
    });
    const pyScript = readFileSync(join(tempDir, ".cdas-test-harness.py"), "utf8");
    expect(pyScript).toContain("Refusing vacuous pass: zero Python modules or tests were verified.");
    rmSync(tempDir, { recursive: true, force: true });
  });

  linuxDockerTest("Part 2: mixed inferred Node+Python rejects ambiguous associations before image acquisition or worker creation", async ({ signal }) => {
    const fixtureDir = fixture("mixed-node-py", { "app.js": "console.log('node ok');\n", "calc.py": "print('py ok')\n" });
    const awaitingRes = JSON.parse((await environmentExecutionTool("test", { root: fixtureDir, signal })).text);
    expect(awaitingRes.status, JSON.stringify(awaitingRes)).toBe("NEEDS_SPECIFICATION");
    expect(awaitingRes.image_digest).toBeNull();

    const profile = (await captureReviewStage0(fixtureDir)).dede!;
    const authorizedRes = JSON.parse((await withDedeReview({ reviewId: "mixed-inferred-preflight", storage: resolveCacheRoot(), profile, policyIdentity: dedePolicyIdentity() }, () => environmentExecutionTool("test", { root: fixtureDir, authorize: true, signal }))).text);
    if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
      const destination = join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "mixed-runtime"); mkdirSync(destination, { recursive: true });
      writeFileSync(join(destination, "response.json"), JSON.stringify(authorizedRes, null, 2));
      if (authorizedRes.environment_specification?.final) cpSync(dirname(authorizedRes.environment_specification.final), join(destination, "bundle"), { recursive: true });
    }
    expect(authorizedRes.status, JSON.stringify(authorizedRes)).toBe("NEEDS_SPECIFICATION");
    expect(authorizedRes.commands).toEqual([]);
    expect(authorizedRes.worker_session).toBeUndefined();
    expect(authorizedRes.image_digest).toBeNull();
    expect(authorizedRes.reasons.join(" ")).toContain("Project association or relationship requires resolution");
    expect(authorizedRes.environment_parts.filter((part: { group: string }) => part.group !== "primary")).toEqual([
      expect.objectContaining({ group: "node", status: "NEEDS_SPECIFICATION", image_progress: expect.objectContaining({ decision: "BEFORE_CATALOG", execution_digest: null }) }),
      expect.objectContaining({ group: "python", status: "NEEDS_SPECIFICATION", image_progress: expect.objectContaining({ decision: "BEFORE_CATALOG", execution_digest: null }) }),
    ]);
    const bundle = JSON.parse(readFileSync(authorizedRes.environment_specification.final, "utf8"));
    expect(bundle.document.profile.coverage.status).toBe("PARTIAL");
    expect(bundle.document.plan.recipes.length).toBeGreaterThan(0);
    for (const recipe of bundle.document.plan.recipes) {
      expect(recipe.commands).toEqual([]);
      expect(recipe.unresolved.length).toBeGreaterThan(0);
    }

  }, 35 * 60_000);
});

describe("unitsDependingOn: dotnet projects waiting for approval", () => {
  it("identifies transitive project references", () => {
    const files: Record<string, string> = {
      "src/Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Grpc.AspNetCore" Version="2.64.0" /></ItemGroup></Project>',
      "tests/Api.Tests/Api.Tests.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="../../src/Api/Api.csproj" /></ItemGroup></Project>',
    };
    const read = (p: string): string | null => files[p] ?? null;
    const leftOut = new Set(["dotnet:src/Api/Api.csproj"]);
    const result = unitsDependingOn(["dotnet:src/Api/Api.csproj", "dotnet:tests/Api.Tests/Api.Tests.csproj"], leftOut, read);
    expect(result).toEqual(["dotnet:tests/Api.Tests/Api.Tests.csproj"]);
  });

  it("handles transitive chains (A -> B -> C)", () => {
    const files: Record<string, string> = {
      "src/Core/Core.csproj": '<Project Sdk="Microsoft.NET.Sdk" />',
      "src/Service/Service.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="../Core/Core.csproj" /></ItemGroup></Project>',
      "src/Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference Include="../Service/Service.csproj" /></ItemGroup></Project>',
    };
    const read = (p: string): string | null => files[p] ?? null;
    const leftOut = new Set(["dotnet:src/Core/Core.csproj"]);
    const result = unitsDependingOn(["dotnet:src/Core/Core.csproj", "dotnet:src/Service/Service.csproj", "dotnet:src/Api/Api.csproj"], leftOut, read);
    expect(result.sort()).toEqual(["dotnet:src/Api/Api.csproj", "dotnet:src/Service/Service.csproj"]);
  });

  it("returns empty when no units reference leftOut units", () => {
    const files: Record<string, string> = {
      "src/Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk" />',
      "tests/Api.Tests/Api.Tests.csproj": '<Project Sdk="Microsoft.NET.Sdk" />',
    };
    const read = (p: string): string | null => files[p] ?? null;
    const leftOut = new Set(["dotnet:src/Other/Other.csproj"]);
    const result = unitsDependingOn(["dotnet:src/Api/Api.csproj", "dotnet:tests/Api.Tests/Api.Tests.csproj"], leftOut, read);
    expect(result).toEqual([]);
  });

  it("handles unreadable files gracefully", () => {
    const read = (p: string): string | null => (p === "src/Api/Api.csproj" ? null : '<Project Sdk="Microsoft.NET.Sdk" />');
    const leftOut = new Set(["dotnet:src/Api/Api.csproj"]);
    const result = unitsDependingOn(["dotnet:src/Api/Api.csproj", "dotnet:tests/Api.Tests/Api.Tests.csproj"], leftOut, read);
    expect(result).toEqual([]);
  });

  it("ignores non-dotnet units", () => {
    const read = (_p: string): string | null => '<Project Sdk="Microsoft.NET.Sdk" />';
    const leftOut = new Set(["node:package.json"]);
    const result = unitsDependingOn(["node:package.json", "dotnet:src/Api/Api.csproj"], leftOut, read);
    expect(result).toEqual([]);
  });
});
