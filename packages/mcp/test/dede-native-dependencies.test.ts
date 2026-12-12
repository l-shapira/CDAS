import { expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { captureReviewStage0 } from "../src/dede.js";
import { fixtureRepo } from "../../store/test/helpers.js";
import { cmakeCommands } from "@cdas/runner";
import { discoveryCoverage } from "@cdas/dede";
import { resolveCmakeVcpkgExecutionProfile } from "../src/dede-native-dependencies.js";

const project = readFileSync(new URL("./fixtures/windows-dede/Acceptance.csproj", import.meta.url), "utf8");
const lock = readFileSync(new URL("./fixtures/windows-dede/packages.lock.json", import.meta.url), "utf8");
it("reads bound C# source and normalizes all locked NuGet identities without executing source", async () => {
  const source = 'using Xunit; public class Tests { [Fact] public void Pass() { Assert.True(true); } }';
  const root = fixtureRepo({ "app/Acceptance.csproj": project, "app/packages.lock.json": lock, "app/Acceptance.cs": source });
  const profile = (await captureReviewStage0(root)).dede!;
  expect(profile.requirements.find(r => r.id === "cdas:dotnet:app/Acceptance.csproj:dependencies")?.disposition).toBe("resolved");
  expect(profile.requirements.some(r => r.id === "cdas:problem:app/Acceptance.cs")).toBe(false);
  const dependencies = profile.projects[0]!.dependencies;
  expect(dependencies).toHaveLength(14);
  expect(dependencies.filter(d => d.relationship === "direct")).toHaveLength(4);
  expect(dependencies.every(d => d.integrity?.startsWith("sha512-") && d.evidence.path === "app/packages.lock.json")).toBe(true);
  expect(readFileSync(join(root, "app/Acceptance.cs"), "utf8")).toBe(source);
});
it("keeps absent, malformed, incomplete and dynamically configured NuGet dependencies unresolved", async () => {
  for (const files of [
    { "app.csproj": project },
    { "app.csproj": project, "packages.lock.json": "{}" },
    { "app.csproj": project.replace("Newtonsoft.Json", "Missing.Package"), "packages.lock.json": lock },
    { "app.csproj": project, "packages.lock.json": lock, "Directory.Packages.props": "<Project/>" },
    { "app.csproj": project.replace('Version="13.0.4"', 'Version="$(Version)"'), "packages.lock.json": lock },
    { "app.csproj": project.replace('Version="13.0.4"', 'Version="13.0.3"'), "packages.lock.json": lock },
    { "app.csproj": project.replaceAll('"', "'").replace("Version='13.0.4'", "Version='13.0.3'"), "packages.lock.json": lock },
  ]) {
    const profile = (await captureReviewStage0(fixtureRepo(files))).dede!;
    expect(profile.requirements.find(r => r.id === "cdas:dotnet:app.csproj:dependencies")?.disposition).toBe("unsupported");
  }
});
it("recognizes a literal dependency-free project without claiming package installation", async () => {
  const profile = (await captureReviewStage0(fixtureRepo({ "app.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>', "App.cs": "class App {}" }))).dede!;
  expect(profile.projects[0]!.dependencies).toEqual([]);
  expect(profile.requirements.find(r => r.id === "cdas:dotnet:app.csproj:dependencies")?.disposition).toBe("resolved");
});

const cmake = "cmake_minimum_required(VERSION 3.20)\nproject(local LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 17)\nadd_library(math STATIC math.cpp)\nadd_executable(check check.cpp)\ntarget_link_libraries(check PRIVATE math)\nenable_testing()\nadd_test(NAME check COMMAND check)\n";
it("resolves a bounded local CMake dependency closure without running configuration", async () => {
  const profile = (await captureReviewStage0(fixtureRepo({ "native/CMakeLists.txt": cmake, "native/math.cpp": "int value(){return 42;}", "native/check.cpp": "int value(); int main(){return value()!=42;}" }))).dede!;
  expect(profile.requirements.find(r => r.id === "cdas:cmake:native/CMakeLists.txt:dependencies")?.disposition).toBe("resolved");
  expect(profile.projects.find(p => p.details?.ecosystem === "cpp")?.dependencies).toEqual([]);
  expect(profile.projects.find(p => p.details?.ecosystem === "cpp")?.details?.components?.find(c => c.name === "check")?.prerequisites).toEqual(["cmake:native/CMakeLists.txt:target:math"]);
});
it("accepts only literal approved image headers and fixed module suffixes for native extension targets", async () => {
  const source = `${cmake}add_library(pyanswer MODULE pyanswer.cpp)\ntarget_include_directories(pyanswer PRIVATE /opt/python/include/python3.14)\nset_target_properties(pyanswer PROPERTIES PREFIX \"\" SUFFIX \".so\")\nadd_library(nodeanswer MODULE nodeanswer.cpp)\ntarget_include_directories(nodeanswer PRIVATE /opt/node/include/node)\nset_target_properties(nodeanswer PROPERTIES PREFIX \"\" SUFFIX \".node\")\n`;
  const profile = (await captureReviewStage0(fixtureRepo({ "native/CMakeLists.txt": source, "native/math.cpp": "int value(){return 42;}", "native/check.cpp": "int value(); int main(){return value()!=42;}",
    "native/pyanswer.cpp": "#include <Python.h>\n", "native/nodeanswer.cpp": "#include <node_api.h>\n" }))).dede!;
  expect(profile.requirements.find(r => r.id === "cdas:cmake:native/CMakeLists.txt:dependencies")?.disposition).toBe("resolved");
  expect(profile.projects.find(p => p.details?.ecosystem === "cpp")?.details?.components?.map(component => component.name)).toContain("nodeanswer");
  expect(profile.projects.find(p => p.details?.ecosystem === "cpp")?.details?.components?.map(component => component.name)).toContain("pyanswer");
});
it("retains local CMake link cycles as a required blocker", async () => {
  const profile = (await captureReviewStage0(fixtureRepo({ "CMakeLists.txt": cmake + "target_link_libraries(math PRIVATE check)\n", "math.cpp": "int value(){return 42;}", "check.cpp": "int main(){return 0;}" }))).dede!;
  expect(profile.requirements.some(r => r.id.startsWith("relationship:component:") && r.disposition === "blocked")).toBe(true);
});
it.each([
  "find_package(Boost REQUIRED)", "include(extra.cmake)", "add_subdirectory(vendor)",
  "target_include_directories(check PRIVATE /tmp)", "set_target_properties(check PROPERTIES RUNTIME_OUTPUT_DIRECTORY /tmp)",
  "execute_process(COMMAND setup)", "custom_setup()", "set(CMAKE_TOOLCHAIN_FILE toolchain.cmake)",
  "target_link_libraries(check PRIVATE systemlib)", "target_link_libraries(check PRIVATE $<TARGET_NAME:math>)",
  "add_executable(other ../outside.cpp)",
  "find_package(Boost", "junk", "include(\"unfinished)", "#[[ unfinished", ")",
])("blocks unproven CMake closure: %s", async extra => {
  const profile = (await captureReviewStage0(fixtureRepo({ "CMakeLists.txt": cmake + extra, "math.cpp": "int value(){return 42;}", "check.cpp": "int main(){return 0;}" }))).dede!;
  expect(profile.requirements.find(r => r.id === "cdas:cmake:CMakeLists.txt:dependencies")?.disposition).toBe("unsupported");
});
it("treats if(WIN32) as a branch condition, not an explicit Windows target", async () => {
  const profile = (await captureReviewStage0(fixtureRepo({
    "CMakeLists.txt": `${cmake}if(WIN32)\nfind_package(Boost)\nendif()\n`,
    "math.cpp": "int value(){return 42;}", "check.cpp": "int main(){return 0;}"
  }))).dede!;
  expect(profile.projects.find(p => p.details?.ecosystem === "cpp")?.details?.target.os).toEqual(["linux"]);
  expect(profile.requirements.find(r => r.id === "cdas:cmake:CMakeLists.txt:dependencies")?.disposition).toBe("resolved");
});
it("activates if(WIN32) only when CMake explicitly declares a Windows target", async () => {
  const profile = (await captureReviewStage0(fixtureRepo({
    "CMakeLists.txt": `${cmake}set(CMAKE_SYSTEM_NAME Windows)\nif(WIN32)\nfind_package(Boost)\nendif()\n`,
    "math.cpp": "int value(){return 42;}", "check.cpp": "int main(){return 0;}"
  }))).dede!;
  expect(profile.projects.find(p => p.details?.ecosystem === "cpp")?.details?.target.os).toContain("win32");
  expect(profile.requirements.find(r => r.id === "cdas:cmake:CMakeLists.txt:dependencies")?.disposition).toBe("unsupported");
});
it.each(["CMakePresets.json", "vcpkg.json", "conanfile.py"])("blocks external native configuration %s", async configuration => {
  const profile = (await captureReviewStage0(fixtureRepo({ "CMakeLists.txt": cmake, "math.cpp": "int value(){return 42;}", "check.cpp": "int main(){return 0;}", [configuration]: "{}" }))).dede!;
  expect(profile.requirements.find(r => r.id === "cdas:cmake:CMakeLists.txt:dependencies")?.disposition).toBe("unsupported");
});
it("recomputes discovery coverage after fetched vcpkg ports resolve CMake requirements", async () => {
  const source = "cmake_minimum_required(VERSION 3.20)\nproject(native LANGUAGES CXX)\nfind_package(OpenSSL REQUIRED)\nfind_package(Protobuf REQUIRED)\nadd_executable(native main.cpp)\n";
  const profile = (await captureReviewStage0(fixtureRepo({ "CMakeLists.txt": source, "main.cpp": "int main(){return 0;}" }))).dede!;
  const resolved = resolveCmakeVcpkgExecutionProfile(profile,
    JSON.stringify({ dependencies: ["openssl", "protobuf"] }), `sha256:${"a".repeat(64)}`);
  expect(resolved).not.toBeNull();
  expect(resolved!.coverage).toEqual(discoveryCoverage(resolved!.requirements));
  expect(resolved!.coverage.status).toBe("COMPLETE");
});
it("strict CMake parsing preserves comments and bracket arguments, rejecting incomplete input", () => {
  expect(cmakeCommands('# ignored\nproject([[local]] LANGUAGES CXX)', true)[0]!.args).toEqual(["local", "LANGUAGES", "CXX"]);
  expect(() => cmakeCommands("project(local", true)).toThrow("Unterminated");
  expect(() => cmakeCommands("project(local) trailing", true)).toThrow("Expected");
});
