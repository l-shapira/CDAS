import { expect, it } from "vitest";
import { createReader, runInventory } from "@cdas/repo-intel";
import { planEnvironmentRecipe, vcpkgCmakeIntegrationArgs } from "@cdas/runner";
import { captureReviewStage0, dedeScope, documentFor, hostPlanningInputs } from "../src/dede.js";
import { bindHostCommands, compileReviewCommands, resolveReviewEnvironment } from "../src/environment-resolution.js";
import { bindExecutionPlanning } from "../src/dede-execution-planning.js";
import { cdasPolicy } from "../src/inventory.js";
import { fixtureRepo } from "../../store/test/helpers.js";
import { withReviewExport } from "./dede-test-context.js";
import { resolveCmakeVcpkgExecutionProfile } from "../src/dede-native-dependencies.js";
import { scopeStage15Command } from "../src/environment-execution.js";

const files = { "native/CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(local LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 17)\nadd_executable(check check.cpp)\nenable_testing()\nadd_test(NAME check COMMAND check)\n", "native/check.cpp": "int main(){return 0;}" };
it("resolves the Litex CMake dependency pattern to the fetched vcpkg install", async () => {
  const root = fixtureRepo({
    "native/CMakeLists.txt": [
      "cmake_minimum_required(VERSION 3.20)", "project(local LANGUAGES CXX)", "set(CMAKE_CXX_STANDARD 17)",
      'if(WIN32 AND EXISTS "E:/Program Files/PostgreSQL/18")', 'list(PREPEND CMAKE_PREFIX_PATH "E:/Program Files/PostgreSQL/18")', "endif()",
      "find_package(PostgreSQL REQUIRED)", "find_package(OpenSSL REQUIRED)", "find_package(Protobuf REQUIRED)",
      "find_package(glfw3 CONFIG REQUIRED)", "find_package(imgui CONFIG REQUIRED)", "find_package(OpenGL REQUIRED)",
      'set(PROTO_FILE "${CMAKE_CURRENT_SOURCE_DIR}/proto/litex.proto")', 'set(PROTO_OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/proto")',
      'file(MAKE_DIRECTORY "${PROTO_OUT_DIR}")', 'set(PROTO_SRCS "${PROTO_OUT_DIR}/litex.pb.cc")', 'set(PROTO_HDRS "${PROTO_OUT_DIR}/litex.pb.h")',
      'get_target_property(PROTOC_EXECUTABLE protobuf::protoc LOCATION)',
      'add_custom_command(OUTPUT "${PROTO_SRCS}" "${PROTO_HDRS}" COMMAND "${PROTOC_EXECUTABLE}" ARGS --cpp_out="${PROTO_OUT_DIR}" -I "${CMAKE_CURRENT_SOURCE_DIR}/proto" "${PROTO_FILE}" DEPENDS "${PROTO_FILE}")',
      'set(WORKSTATION_SCHEMA "${CMAKE_CURRENT_SOURCE_DIR}/schema.sql")', 'file(READ "${WORKSTATION_SCHEMA}" WORKSTATION_SCHEMA_SQL)',
      'set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${WORKSTATION_SCHEMA}")',
      'file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/workstation_schema.h" CONTENT "@WORKSTATION_SCHEMA_SQL@" @ONLY)',
      "add_executable(check check.cpp ${PROTO_SRCS} ${PROTO_HDRS})", "target_include_directories(check PRIVATE \"${CMAKE_CURRENT_BINARY_DIR}\" \"${PROTO_OUT_DIR}\")",
      "target_link_libraries(check PRIVATE OpenSSL::SSL protobuf::libprotobuf PostgreSQL::PostgreSQL glfw imgui::imgui OpenGL::GL)", "",
    ].join("\n"),
    "native/check.cpp": "int main(){return 0;}\n", "native/schema.sql": "select 1;\n", "native/proto/litex.proto": "syntax = \\\"proto3\\\";\n",
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const project = profile.projects.find(p => p.details?.ecosystem === "cpp")!;
  expect(profile.requirements.find(r => r.id === `cdas:${project.id}:dependencies`), JSON.stringify(profile.requirements.filter(r => r.subject === project.id))).toMatchObject({ disposition: "resolved" });
  expect(profile.requirements.filter(r => r.id.includes("cmake.route_constraint"))).toEqual(expect.arrayContaining([
    expect.objectContaining({ required: false, severity: "advisory" }),
  ]));
  const resolved = resolveCmakeVcpkgExecutionProfile(profile,
    JSON.stringify({ dependencies: ["libpq", "openssl", "protobuf", "glfw3", "imgui", "opengl"] }), `sha256:${"a".repeat(64)}`);
  expect(resolved).not.toBeNull();
  expect(resolved!.requirements.filter(r => r.required && r.id.startsWith(`native-provider:${project.id}:`)).every(r => r.disposition === "resolved")).toBe(true);
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  const recipe = planEnvironmentRecipe(shared.resolution, shared.read).recipe!;
  const unit = shared.resolution.units.find(u => u.id === project.id)!;
  const install = scopeStage15Command({ executable: "cmake", args: ["-E", "env", "--", "/work/.cdas-native/vcpkg/tool/vcpkg", "install"], text: "vcpkg install", purpose: "install" }, [unit], "install");
  const commands = [install, ...compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands];
  const base = hostPlanningInputs();
  const bound = bindHostCommands(resolved!, { ...base, context: { ...base.context!, platform: { status: "available", value: { os: "linux", architecture: "x64" } } } }, commands, "test");
  const execution = documentFor(resolved!, bindExecutionPlanning(resolved!, bound, commands, recipe));
  expect(execution.plan.recipes[0]!.unresolved).toEqual([]);
  expect(execution.plan.execution?.unresolved).toEqual([]);
  expect(execution.plan.recipes.flatMap(r => r.commands).map(c => c.purpose)).toEqual(["install", "prepare", "build"]);
  expect(vcpkgCmakeIntegrationArgs()).toContain("-DVCPKG_INSTALLED_DIR=/work/.cdas-native/vcpkg/vcpkg_installed");
});
it("plans exported CMake configure/build/test without inventing an install or installation observation", async () => {
  const root = fixtureRepo(files);
  const profile = (await captureReviewStage0(root)).dede!;
  const project = profile.projects.find(p => p.details?.ecosystem === "cpp")!;
  expect(project.details?.dependencySetup).toEqual({ kind: "none", ecosystem: "cpp", provider: "CDAS.cmake-local.v1", evidence: [project.manifest] });
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  const provisioning = planEnvironmentRecipe(shared.resolution, shared.read);
  expect(provisioning.status, JSON.stringify(provisioning)).toBe("READY_FOR_FETCH");
  const commands = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands;
  const base = hostPlanningInputs();
  const inputs = bindExecutionPlanning(profile, bindHostCommands(profile, { ...base, context: { ...base.context!, platform: { status: "available", value: { os: "linux", architecture: "x64" } } } }, commands, "test"), commands, provisioning.recipe!);
  const document = documentFor(profile, inputs);
  expect(document.plan.recipes[0]!.unresolved).toEqual([]);
  expect(document.plan.execution?.unresolved).toEqual([]);
  expect(document.plan.execution?.groups).toHaveLength(1);
  const exported = document.plan.recipes.flatMap(r => r.commands);
  expect(exported.map(c => c.purpose)).toEqual(["prepare", "build", "test"]);
  expect(exported.flatMap(c => c.prerequisites)).not.toContain(`${project.id}:install`);
  expect(document.plan.requirements.find(r => r.id === `${project.id}:dependencies`)?.applicability).toBe("not-applicable");
  expect(document.reconciliation.observations).toEqual([]);
  expect(document.reconciliation.gaps.some(g => g.requirement === `${project.id}:dependencies`)).toBe(false);
  expect(document.reconciliation.gaps.some(g => g.requirement === `${project.id}:runtime` && g.disposition === "open")).toBe(true);
});
it("never publishes no-setup semantics for unsupported native dependencies", async () => {
  const profile = (await captureReviewStage0(fixtureRepo({ ...files, "native/CMakeLists.txt": files["native/CMakeLists.txt"] + "find_package(External REQUIRED)\n" }))).dede!;
  const project = profile.projects.find(p => p.details?.ecosystem === "cpp")!;
  expect(project.details?.dependencySetup).toBeUndefined();
  expect(profile.requirements.find(r => r.id === `cdas:${project.id}:dependencies`)?.disposition).toBe("unsupported");
  expect(documentFor(profile).plan.recipes[0]!.unresolved).toContain("Locked installation command unavailable");
});

it("defers missing sources for optional targets to the selected CMake configuration", async () => {
  const root = fixtureRepo({
    ...files,
    "native/CMakeLists.txt": files["native/CMakeLists.txt"] + [
      'option(BUILD_EXPERIMENT "Build experimental tooling" OFF)',
      'if(BUILD_EXPERIMENT)', 'add_executable(experiment ../experiments/missing.cpp)',
      'target_compile_features(experiment PRIVATE cxx_std_17)', 'endif()', '',
    ].join("\n"),
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const project = profile.projects.find(p => p.details?.ecosystem === "cpp")!;
  expect(project.details?.dependencySetup?.kind).toBe("none");
  expect(project.details?.components).toContainEqual(expect.objectContaining({
    name: "experiment", sources: [expect.objectContaining({ path: "experiments/missing.cpp", status: "unresolved" })],
  }));
  expect(profile.requirements.filter(requirement => requirement.evidence.some(ref => ref.path === "native/CMakeLists.txt")))
    .toEqual(expect.arrayContaining([expect.objectContaining({ reason: expect.stringContaining("CMake target experiment requires configured source membership"), required: false })]));
  expect(profile.requirements.some(requirement => requirement.required && requirement.reason.includes("experiments/missing.cpp"))).toBe(false);
});

it("retains a bound CTest script registration and leaves unrelated Python unassigned", async () => {
  const root = fixtureRepo({
    ...files,
    "native/CMakeLists.txt": files["native/CMakeLists.txt"] + 'add_test(NAME python_check COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/check.py")\n',
    "native/check.py": "assert True\n",
    "side.py": "assert True\n",
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const cpp = profile.projects.find(project => project.details?.ecosystem === "cpp")!;
  expect(cpp.details?.components).toEqual(expect.arrayContaining([expect.objectContaining({
    name: "python_check", sources: [expect.objectContaining({ path: "native/check.py", status: "available" })],
    inclusionReason: expect.stringContaining("verified python3 interpreter"),
  })]));
  expect(cpp.details?.components?.some(component => component.sources.some(source => source.path === "side.py"))).toBe(false);
  expect(profile.projects.some(project => project.details?.ecosystem === "python")).toBe(false);
});

it("binds the selected CMake preset file to each configure, build and test action", async () => {
  const presetPath = "native/CMakePresets.json";
  const root = fixtureRepo({ ...files, [presetPath]: JSON.stringify({ version: 3, configurePresets: [
    { name: "windows", generator: "Visual Studio 17 2022" },
    { name: "cdas", generator: "Unix Makefiles", binaryDir: "${sourceDir}/build/review" },
  ] }) });
  const profile = (await captureReviewStage0(root)).dede!;
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  const commands = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands;
  expect(commands.map(command => command.args)).toEqual([
    ["-S", "native", "-B", "native/build/review", "--preset", "cdas"],
    ["--build", "native/build/review"], ["--test-dir", "native/build/review", "--output-on-failure"],
  ]);
  const bound = bindHostCommands(profile, hostPlanningInputs(), commands, "test");
  for (const command of bound.context!.hostCommands!.projects.flatMap(project => project.commands)) {
    expect(command.evidence).toContainEqual({ path: presetPath, digest: profile.inventory.entries.find(entry => entry.path === presetPath)?.digest, key: "" });
  }
});

it("reports an unsupported preset instead of silently building the default configuration", async () => {
  const root = fixtureRepo({ ...files, "native/CMakePresets.json": JSON.stringify({ version: 3, configurePresets: [
    { name: "cdas", generator: "Unix Makefiles", binaryDir: "${sourceDir}/../outside" },
  ] }) });
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  const plan = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read);
  expect(plan.commands).toEqual([]);
  expect(plan.configuration_blockers).toEqual([expect.stringContaining("binaryDir under ${sourceDir}/build")]);
});

it("selects a project-declared CMake preset with inherits and reports ambiguity when unselected", async () => {
  const presetPath = "native/CMakePresets.json";
  const root = fixtureRepo({
    ...files,
    [presetPath]: JSON.stringify({
      version: 3,
      configurePresets: [
        { name: "base", hidden: true, generator: "Unix Makefiles", cacheVariables: { CMAKE_EXPORT_COMPILE_COMMANDS: { type: "BOOL", value: "ON" } } },
        { name: "linux-debug", inherits: "base", binaryDir: "${sourceDir}/build/debug", cacheVariables: { CMAKE_BUILD_TYPE: { type: "STRING", value: "Debug" } } },
        { name: "linux-release", inherits: "base", binaryDir: "${sourceDir}/build", cacheVariables: { CMAKE_BUILD_TYPE: "Release" } },
      ],
      buildPresets: [
        { name: "linux-debug", configurePreset: "linux-debug" },
        { name: "linux-release", configurePreset: "linux-release" },
      ],
      testPresets: [
        { name: "linux-release", configurePreset: "linux-release", output: { outputOnFailure: true } },
      ],
    }),
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const project = profile.projects.find(p => p.details?.ecosystem === "cpp")!;
  expect(project.details?.dependencySetup?.kind).toBe("none");
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  const ambiguous = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read);
  expect(ambiguous.commands).toEqual([]);
  expect(ambiguous.configuration_blockers).toEqual([expect.stringContaining("pass cmake_preset to select one")]);
  const selected = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read, undefined, "linux-release");
  expect(selected.configuration_blockers ?? []).toEqual([]);
  expect(selected.commands.map(command => command.args)).toEqual([
    ["-S", "native", "-B", "native/build", "--preset", "linux-release"],
    ["--build", "--preset", "linux-release"],
    ["--preset", "linux-release"],
  ]);
  const bound = bindHostCommands(profile, hostPlanningInputs(), selected.commands, "test");
  for (const command of bound.context!.hostCommands!.projects.flatMap(p => p.commands)) {
    expect(command.evidence).toContainEqual({ path: presetPath, digest: profile.inventory.entries.find(e => e.path === presetPath)?.digest, key: "" });
  }
});

it("plans local GNU Make C++ build and test alongside loose Python scripts", async () => {
  const root = fixtureRepo({
    "native/Makefile": "CXX := g++\nCXXFLAGS := -std=c++17 -Wall\nall: check\ncheck: main.cpp\n\t$(CXX) $(CXXFLAGS) -o check main.cpp\ntest: check\n\t./check\n",
    "native/main.cpp": "int main(){return 0;}\n",
    "tools/helper.py": "assert True\n",
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const project = profile.projects.find(p => p.details?.ecosystem === "cpp")!;
  expect(project.id).toBe("make:native/Makefile");
  expect(project.details?.dependencySetup).toEqual({ kind: "none", ecosystem: "cpp", provider: "CDAS.make-local.v1", evidence: [project.manifest] });
  expect(profile.projects.some(p => p.details?.ecosystem === "python")).toBe(false);
  const { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
  const shared = await withReviewExport(root, () => resolveReviewEnvironment(createReader(root, binding), {}));
  const provisioning = planEnvironmentRecipe(shared.resolution, shared.read);
  expect(provisioning.status, JSON.stringify(provisioning)).toBe("READY_FOR_FETCH");
  expect(provisioning.recipe?.ecosystems.find(e => e.name === "cpp")?.requirements.some(r => r.component === "make")).toBe(true);
  const commands = compileReviewCommands(shared.resolution, "test", shared.allPaths, shared.read).commands;
  expect(commands.map(c => c.text)).toEqual(["node .cdas-tools/audit_cdas_cpp_makefile.mjs native --allow-make --full", "make -C native", "make -C native test"]);
  const base = hostPlanningInputs();
  const inputs = bindExecutionPlanning(profile, bindHostCommands(profile, { ...base, context: { ...base.context!, platform: { status: "available", value: { os: "linux", architecture: "x64" } } } }, commands, "test"), commands, provisioning.recipe!);
  const document = documentFor(profile, inputs);
  expect(document.plan.recipes[0]!.unresolved).toEqual([]);
  expect(document.plan.execution?.unresolved).toEqual([]);
  expect(document.plan.recipes.flatMap(r => r.commands).map(c => c.purpose)).toEqual(["prepare", "build", "test"]);
});

it("blocks local Make no-setup semantics when Makefile uses pkg-config", async () => {
  const root = fixtureRepo({
    "native/Makefile": "CXXFLAGS := -std=c++17 $(shell pkg-config --cflags openssl)\nall:\n\tg++ $(CXXFLAGS) main.cpp -o app\n",
    "native/main.cpp": "int main(){return 0;}\n",
  });
  const profile = (await captureReviewStage0(root)).dede!;
  const project = profile.projects.find(p => p.details?.ecosystem === "cpp")!;
  expect(project.details?.dependencySetup).toBeUndefined();
  expect(profile.requirements.find(r => r.id === `cdas:${project.id}:dependencies`)?.disposition).toBe("unsupported");
});
