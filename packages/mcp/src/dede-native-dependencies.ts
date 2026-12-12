import { posix } from "node:path";
import { defaultLogger } from "@cdas/core";
import { discoveryCoverage, type Dependency, type Inventory, type Profile, type SourceReference } from "@cdas/dede";
import { chooseArtifact, cmakeCommands, parseNugetPackageLock, PYTHON_IMAGES, readLockfile, resolvePythonRuntime, validatePythonProjectLock } from "@cdas/runner";
import { cmakePreset } from "./cmake-presets.js";

/** CMake package names mapped to ports supported by CDAS's vcpkg provider. */
export const CMAKE_VCPKG_PORTS = new Map([
  ["sqlcipher", "sqlcipher"], ["openssl", "openssl"], ["protobuf", "protobuf"],
  ["glfw3", "glfw3"], ["glfw", "glfw3"], ["imgui", "imgui"], ["opengl", "opengl"],
  ["postgresql", "libpq"], ["duckdb", "duckdb"], ["zlib", "zlib"],
]);

/**
 * Resolve Stage 0's source declarations for a DEDE execution export only after
 * CDAS has fetched the mapped vcpkg inputs. Stage 0 itself remains immutable.
 * The install action is still a required prerequisite; a failed install keeps
 * configure/build undispatchable.
 */
export function resolveCmakeVcpkgExecutionProfile(profile: Profile, manifestText: string, assetTreeDigest: string): Profile | null {
  const reject = (reason: string) => { defaultLogger.event("dede.native.provider.unresolved", { source: profile.sourceDigest, asset_tree_digest: assetTreeDigest, reason }, "DEBUG"); return null; };
  if (!/^sha256:[0-9a-f]{64}$/i.test(assetTreeDigest)) return reject("Fetched vcpkg asset tree has no valid SHA-256 identity");
  let manifest: { dependencies?: unknown };
  try { manifest = JSON.parse(manifestText) as typeof manifest; } catch { return reject("Resolved vcpkg manifest is not valid JSON"); }
  if (!Array.isArray(manifest.dependencies)) return reject("Resolved vcpkg manifest has no dependency list");
  const ports = new Set(manifest.dependencies.flatMap(item => {
    const name = typeof item === "string" ? item : item && typeof item === "object" && "name" in item ? String((item as { name: unknown }).name) : "";
    return name ? [name.toLowerCase()] : [];
  }));
  const projects = profile.projects.filter(project => project.details?.ecosystem === "cpp" && project.manifest.path.toLowerCase().endsWith("cmakelists.txt"));
  if (!projects.length) return reject("Stage 0 export has no CMake project for the vcpkg provider");
  const mappedFor = (kind: string, value: string): string | undefined => {
    if (kind === "cmake.required_tool" && value.toLowerCase() === "protoc") return "protobuf";
    if (kind !== "cmake.required_package") return undefined;
    return CMAKE_VCPKG_PORTS.get(value.toLowerCase());
  };
  for (const project of projects) {
    const dependencyRequirement = profile.requirements.find(requirement => requirement.id === `cdas:${project.id}:dependencies`);
    if (!dependencyRequirement || dependencyRequirement.disposition !== "resolved") return reject(`Stage 0 dependency closure for ${project.id} is not statically supported`);
    const required = (profile.declarations ?? []).filter(fact => fact.subject === project.id && fact.context === "requirement" && (fact.kind === "cmake.required_package" || fact.kind === "cmake.required_tool"));
    if (required.some(fact => {
      const port = mappedFor(fact.kind, fact.value);
      return !port || !ports.has(port);
    })) return reject(`Resolved vcpkg manifest does not cover every required CMake package for ${project.id}`);
  }
  const projectIds = new Set(projects.map(project => project.id));
  const requirements = profile.requirements.map(requirement => {
    if (!projectIds.has(requirement.subject) || !requirement.required) return requirement;
    if (requirement.id === `cdas:${requirement.subject}:dependencies`) {
      return { ...requirement, disposition: "resolved" as const,
        reason: `CMake dependencies map to the fetched vcpkg manifest; worker installation is a required DEDE action prerequisite (asset tree ${assetTreeDigest})` };
    }
    const declaration = (profile.declarations ?? []).find(fact => requirement.id.includes(`:${fact.kind}:${fact.value}`) && fact.subject === requirement.subject);
    const port = declaration && mappedFor(declaration.kind, declaration.value);
    if (!port || !requirement.id.startsWith(`native-provider:${requirement.subject}:`)) return requirement;
    return { ...requirement, disposition: "resolved" as const,
      reason: `${declaration!.value} is provided by vcpkg port ${port}; worker installation is a required DEDE action prerequisite (manifest asset tree ${assetTreeDigest})` };
  });
  const enrichedProjects = profile.projects.map(project => {
    if (!projectIds.has(project.id)) return project;
    const dependencies: Dependency[] = [];
    const seen = new Set<string>();
    for (const fact of (profile.declarations ?? []).filter(item => item.subject === project.id && item.context === "requirement")) {
      const port = mappedFor(fact.kind, fact.value);
      if (!port || seen.has(port)) continue;
      seen.add(port);
      dependencies.push({ name: port, relationship: "direct", constraint: null, version: null, integrity: null, location: null,
        evidence: { path: fact.source.path, digest: fact.source.digest, key: fact.source.key } });
    }
    return { ...project, dependencies };
  });
  defaultLogger.event("dede.native.provider.resolved", { source: profile.sourceDigest, projects: [...projectIds], asset_tree_digest: assetTreeDigest, manifest_dependencies: [...ports].sort(), resolution: "latest supported versions from fetched vcpkg registry; installation remains a DEDE prerequisite" }, "DEBUG");
  const coverage = discoveryCoverage(requirements, {
    cancelled: profile.coverage.status === "CANCELLED",
    cannotStart: profile.coverage.status === "BLOCKED",
  });
  return { ...profile, projects: enrichedProjects, requirements, coverage };
}

/** Literal, single-file CMake projects only. Unknown commands/configuration are
 * blockers: absence of find_package alone cannot establish dependency closure. */
export function collectCmakeDependencies(manifest: string, inventory: Inventory, texts: ReadonlyMap<string, string>, targetPlatform: "linux" | "windows" = "linux"):
  { ok: true; dependencies: Dependency[]; evidence: SourceReference[] } | { ok: false; reason: string } {
  const reject = (reason: string) => ({ ok: false as const, reason });
  const rejectCommand = (command: ReturnType<typeof cmakeCommands>[number], reason: string) => {
    const rendered = `${command.name}(${command.args.join(" ")})`.slice(0, 240);
    defaultLogger.event("dede.cmake.dependencies.rejected_command", {
      manifest, line: command.line, command: rendered, conditional: command.conditional, reason,
    }, "DEBUG");
    return reject(`${reason} at ${manifest}:${command.line}: ${rendered}`);
  };
  const entry = inventory.entries.find(e => e.path === manifest);
  const text = texts.get(manifest);
  if (!entry?.digest || text === undefined) return reject("CMake manifest has no readable source identity");
  const directory = manifest.slice(0, -"CMakeLists.txt".length);
  const ancestors = ["", ...directory.split("/").filter(Boolean).map((_, i, parts) => `${parts.slice(0, i + 1).join("/")}/`)];
  if (inventory.entries.some(e => ancestors.some(dir => ["vcpkg.json", "conanfile.txt", "conanfile.py"].includes(e.path.slice(dir.length)) && e.path.startsWith(dir)))) return reject("Native package-manager configuration requires bound dependency resolution");
  const preset = cmakePreset(manifest, path => texts.get(path) ?? null);
  if (preset.status === "unsupported") return reject(preset.reason);
  let commands: ReturnType<typeof cmakeCommands>;
  try { commands = cmakeCommands(text, true); }
  catch (error) { return reject(`CMake syntax is not statically supported: ${(error as Error).message}`); }
  // Resolve literal platform predicates for the selected CMake worker before
  // validating commands, so unsupported commands in a known-inactive branch
  // cannot block this platform's build.
  const inactivePlatformLines = new Set<number>();
  const platformValue = (args: string[]): boolean | undefined => {
    if (args.length === 1) {
      const value = args[0]!.toUpperCase();
      if (value === "WIN32" || value === "MSVC") return targetPlatform === "windows";
      if (value === "UNIX" || value === "LINUX") return targetPlatform === "linux";
      if (["APPLE", "MINGW", "CYGWIN"].includes(value)) return false;
      return undefined;
    }
    if (args.length === 2 && args[0]!.toUpperCase() === "NOT") {
      const value = platformValue([args[1]!]);
      return value === undefined ? undefined : !value;
    }
    if (args.length === 3 && ["AND", "OR"].includes(args[1]!.toUpperCase())) {
      const left = platformValue([args[0]!]), right = platformValue([args[2]!]);
      if (args[1]!.toUpperCase() === "AND") return left === false || right === false ? false : left === true && right === true ? true : undefined;
      return left === true || right === true ? true : left === false && right === false ? false : undefined;
    }
    if (args.length === 4 && args[1]!.toUpperCase() === "AND" && args[2]!.toUpperCase() === "EXISTS") {
      const value = platformValue([args[0]!]);
      return value === false ? false : undefined;
    }
    return undefined;
  };
  const branchStack: { parent: boolean; condition: boolean | undefined }[] = [];
  let branchActive = true;
  for (const command of commands) {
    if (command.name === "if") {
      const condition = platformValue(command.args);
      branchStack.push({ parent: branchActive, condition });
      branchActive = branchActive && condition !== false;
    } else if (command.name === "else") {
      const frame = branchStack[branchStack.length - 1];
      if (frame) branchActive = frame.parent && frame.condition !== true;
    } else if (command.name === "endif") {
      const frame = branchStack.pop();
      if (frame) branchActive = frame.parent;
    } else if (!branchActive) inactivePlatformLines.add(command.line);
  }
  const allowed = new Set([
    "cmake_minimum_required", "project", "set", "option", "add_executable", "add_library",
    "target_link_libraries", "target_compile_features", "target_include_directories",
    "set_target_properties", "enable_testing", "add_test", "target_sources", "if", "else", "endif",
    "find_package", "file", "get_target_property", "add_custom_command", "include_directories", "list", "set_property",
    "add_subdirectory", "add_dependencies"
  ]);
  const conditionalCommands = new Set([
    "set", "add_executable", "add_library", "target_sources", "target_link_libraries",
    "target_compile_features", "target_include_directories", "set_target_properties",
    "add_test", "else", "endif", "if", "find_package", "file", "add_custom_command", "list"
  ]);
  const pythonTestSource = (command: typeof commands[number]): string | undefined => {
    const a = command.args;
    if (command.name !== "add_test" || a.length !== 5 || a[0] !== "NAME" || a[2] !== "COMMAND" || a[3] !== "python3") return;
    return /^\$\{CMAKE_CURRENT_SOURCE_DIR\}\/([A-Za-z0-9_./-]+\.py)$/.exec(a[4]!)?.[1];
  };
  const unsupportedCommand = commands.find(c => !inactivePlatformLines.has(c.line) && ((c.conditional && !conditionalCommands.has(c.name)) || !allowed.has(c.name)));
  if (unsupportedCommand) {
    const reason = !allowed.has(unsupportedCommand.name)
      ? "Unrecognized or unsupported CMake command"
      : "Conditional CMake command is not supported in this context";
    return rejectCommand(unsupportedCommand, reason);
  }
  if (commands.filter(c => c.name === "project").length !== 1 || !commands.some(c => c.name === "cmake_minimum_required")) return reject("Literal CMake project and minimum version declarations are required");
  const targets = new Set<string>();
  const threadsModule = commands.some(command => command.name === "find_package" && command.args.join(" ") === "Threads MODULE REQUIRED");
  const linkQualifiers = new Set(["PRIVATE", "PUBLIC", "INTERFACE", "debug", "optimized", "general"]);
  const boundPath = (path: string) => posix.normalize(directory + path);
  const relativeSource = (path: string) => /^[A-Za-z0-9_./+-]+$/.test(path) && !path.startsWith("/") && boundPath(path) !== ".." && !boundPath(path).startsWith("../");
  const vars = new Map<string, string[]>();
  // Model CMake's source/output roots without substituting a host path.
  // The binary marker is only for generated files in the worker build tree.
  vars.set("CMAKE_CURRENT_SOURCE_DIR", ["."]);
  vars.set("CMAKE_CURRENT_BINARY_DIR", ["@CDAS_BINARY_DIR@"]);
  for (const c of commands) {
    if (inactivePlatformLines.has(c.line)) continue;
    if (c.name === "set" && c.args.length >= 2) {
      vars.set(c.args[0]!, c.args.slice(1));
    }
  }
  const expand = (arg: string): string[] => {
    let res = [arg];
    for (let depth = 0; depth < 16; depth++) {
      let changed = false;
      const next: string[] = [];
      for (const item of res) {
        const m = /\$\{([A-Za-z0-9_]+)\}/.exec(item);
        if (m && vars.has(m[1]!)) {
          changed = true;
          for (const v of vars.get(m[1]!)!) {
            if (next.length >= 256) return [arg];
            next.push(item.replace(m[0]!, v));
          }
        } else next.push(item);
      }
      if (!changed || !next.length) return res;
      res = next;
    }
    return [arg];
  };
  const generated = new Set<string>();
  for (const c of commands) {
    if (inactivePlatformLines.has(c.line)) continue;
    if (c.name === "add_custom_command") {
      const idx = c.args.indexOf("OUTPUT");
      if (idx >= 0) {
        for (const file of c.args.slice(idx + 1)) {
          if (["COMMAND", "DEPENDS", "BYPRODUCTS", "WORKING_DIRECTORY", "COMMENT", "VERBATIM"].includes(file)) break;
          for (const candidate of expand(file)) {
            generated.add(candidate);
            generated.add(posix.normalize(posix.join(directory, candidate)));
          }
        }
      }
    }
    if (c.name === "file" && c.args[0] === "CONFIGURE") {
      const output = c.args.indexOf("OUTPUT");
      const target = output >= 0 ? c.args[output + 1] : undefined;
      if (target) for (const candidate of expand(target)) generated.add(candidate);
    }
  }
  const isGenerated = (arg: string) => expand(arg).every(f => generated.has(f) || generated.has(posix.normalize(posix.join(directory, f))));
  const localSource = (path: string) => isGenerated(path) || (relativeSource(path) && inventory.entries.some(e => e.path === boundPath(path) && e.status === "available" && e.digest));
  for (const command of commands) {
    if (inactivePlatformLines.has(command.line)) continue;
    const a = command.args;
    // These two non-executable CMake forms occur in ordinary projects and
    // are safe to model narrowly: a platform-specific package prefix and a
    // local configure dependency. Other list/property mutations stay blocked.
    if (command.name === "list" && !(a.length >= 3 && ["PREPEND", "APPEND"].includes(a[0]!) && a[1] === "CMAKE_PREFIX_PATH" && a.slice(2).every(value => /^[A-Za-z]:[\\/][^\r\n\0]*$/.test(value)))) {
      return reject("Only literal list(PREPEND|APPEND CMAKE_PREFIX_PATH ...) is supported for native package routing");
    }
    const isDirectoryConfigureDepends = a.length >= 5 && a[0] === "DIRECTORY" && a[1] === "APPEND" && a[2] === "PROPERTY" && a[3] === "CMAKE_CONFIGURE_DEPENDS" && a.slice(4).every(value => expand(value).every(localSource));
    const SAFE_TARGET_PROPERTIES = new Set(["CXX_STANDARD", "CXX_STANDARD_REQUIRED", "CXX_EXTENSIONS", "C_STANDARD", "C_STANDARD_REQUIRED", "C_EXTENSIONS", "POSITION_INDEPENDENT_CODE", "OUTPUT_NAME"]);
    const isSafeTargetProperty = a.length >= 5 && a[0] === "TARGET" && /^[A-Za-z0-9._-]+$/.test(a[1]!) && a[2] === "PROPERTY" && SAFE_TARGET_PROPERTIES.has(a[3]!) && a.slice(4).every(value => /^[A-Za-z0-9._+-]+$/.test(value));
    if (command.name === "set_property" && !isDirectoryConfigureDepends && !isSafeTargetProperty) {
      return reject("Only local-file directory CMAKE_CONFIGURE_DEPENDS or literal safe TARGET properties are supported");
    }
    if (command.name === "file") {
      const mode = a[0];
      if (mode === "READ") {
        if (a.length < 3 || !expand(a[1]!).every(localSource) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(a[2]!)) return reject("CMake file(READ) must read a bound local file into a literal variable");
      } else if (mode === "MAKE_DIRECTORY") {
        if (a.length < 2 || !a.slice(1).every(value => expand(value).every(candidate => candidate === "@CDAS_BINARY_DIR@" || candidate.startsWith("@CDAS_BINARY_DIR@/")))) return reject("CMake file(MAKE_DIRECTORY) must stay under the worker build directory");
      } else if (mode === "CONFIGURE") {
        const output = a.indexOf("OUTPUT"), content = a.indexOf("CONTENT");
        const target = output >= 0 ? a[output + 1] : undefined;
        if (!target || content < 0 || !expand(target).every(candidate => candidate.startsWith("@CDAS_BINARY_DIR@/")) || a.slice(content + 2).some(arg => arg !== "@ONLY")) return reject("CMake file(CONFIGURE) must write literal content under the worker build directory");
      } else return reject(`CMake file(${mode ?? ""}) is not a supported local configure operation`);
    }
    if (command.name === "add_subdirectory") return reject("Nested CMake projects require independently verified dependency closure");
    if (command.name === "set" && a[0] === "CMAKE_TOOLCHAIN_FILE") return reject("CMake toolchain file requires bound platform and compiler resolution");
    if (command.name === "set" && a[0] === "CMAKE_CXX_STANDARD" && !(a.length === 2 && /^(11|14|17|20|23|26)$/.test(a[1]!))) return reject("Only literal CMAKE_CXX_STANDARD assignments are supported");
    if (command.name === "add_executable" || command.name === "add_library") {
      const name = a[0];
      const source = a.slice(command.name === "add_library" && ["STATIC", "SHARED", "MODULE"].includes(a[1] ?? "") ? 2 : 1);
      if (!name || !/^[A-Za-z_][A-Za-z0-9_-]*$/.test(name) || targets.has(name) || !source.length || !source.every(command.conditional ? relativeSource : localSource)) return reject("CMake targets require unique literal names and source paths inside the bound repository");
      targets.add(name);
    }
  }
  if (!targets.size) return reject("No statically supported CMake build target");
  const conditions = new Set(["UNIX", "WIN32", "APPLE", "MSVC", "LINUX", "MINGW", "CYGWIN", "NOT", "AND", "OR", "EXISTS"]);
  const supportedPorts = new Set<string>();
  for (const command of commands.filter(command => command.name === "find_package" && !inactivePlatformLines.has(command.line) && command.args.join(" ") !== "Threads MODULE REQUIRED")) {
    const port = CMAKE_VCPKG_PORTS.get((command.args[0] ?? "").toLowerCase());
    if (port) supportedPorts.add(port);
  }
  for (const command of commands) {
    const a = command.args;
    if (inactivePlatformLines.has(command.line)) continue;
    if (command.name === "option") {
      if ((a.length !== 2 && a.length !== 3) || !/^[A-Za-z][A-Za-z0-9_]*$/.test(a[0]!) || /^(?:CMAKE_|CMAKE$)/i.test(a[0]!) || conditions.has(a[0]!) || (a[2] !== undefined && a[2] !== "ON" && a[2] !== "OFF")) return reject("CMake options require unique literal names and boolean defaults");
      conditions.add(a[0]!);
    }
    if (command.name === "if") {
      const literalExists = a.length === 4 && conditions.has(a[0]!) && a[1] === "AND" && a[2] === "EXISTS" && /^[A-Za-z]:[\\/][^\r\n\0]+$/.test(a[3]!);
      if (!(literalExists || a.every(cond => conditions.has(cond) || /^[A-Za-z0-9_]+$/.test(cond)))) return reject("CMake conditions require a literal platform or a previously declared boolean option");
    }
    if (["else", "endif"].includes(command.name) && a.length) return reject("Platform branches require literal control statements");
    if (command.name === "target_sources" && (!targets.has(a[0] ?? "") || a[1] !== "PRIVATE" || a.length < 3
        || !a.slice(2).every(command.conditional ? relativeSource : localSource))) return reject("Only bound local target sources or literal platform-specific source candidates are supported");
    if (command.name === "find_package") {
      const pkg = a[0];
      if (a.join(" ") !== "Threads MODULE REQUIRED") {
        const port = pkg ? CMAKE_VCPKG_PORTS.get(pkg.toLowerCase()) : undefined;
        if (!port) return reject(`No CDAS native package provider is established for ${pkg ?? "an unspecified package"}`);
        supportedPorts.add(port);
      }
    }
    if (command.name === "target_link_libraries") {
      const localLinks = a.slice(1).every(name => {
        if (linkQualifiers.has(name) || targets.has(name) || (threadsModule && name === "Threads::Threads")) return true;
        const prefix = name.includes("::") ? name.slice(0, name.indexOf("::")) : name;
        const port = CMAKE_VCPKG_PORTS.get(prefix.toLowerCase());
        return !!port && supportedPorts.has(port);
      });
      if (!targets.has(a[0] ?? "") || !localLinks) return rejectCommand(command, "CMake links outside bound local targets require verified native providers");
    }
    if (command.name === "target_compile_features" && (!targets.has(a[0] ?? "") || !a.slice(1).every(arg => ["PUBLIC", "PRIVATE", "INTERFACE"].includes(arg) || /^cxx_std_(11|14|17|20|23|26)$/.test(arg)))) return reject("Unrecognized CMake compiler feature requirement");
    if (command.name === "target_include_directories") {
      const target = a[0] ?? "", scope = a[1] ?? "", directories = a.slice(2);
      const runtimeHeaders = new Set(["/opt/python/include/python3.14", "/opt/node/include/node"]);
      const boundDirectory = (path: string) => !path.startsWith("/") && /^[A-Za-z0-9_./+-]+$/.test(path) && !path.split("/").includes("..")
        && inventory.entries.some(e => e.path.startsWith(`${directory}${path.replace(/\/$/, "")}/`) && e.status === "available" && e.digest);
      if (!targets.has(target) || !["PUBLIC", "PRIVATE", "INTERFACE"].includes(scope) || !directories.length
        || !directories.every(path => runtimeHeaders.has(path) || expand(path).every(candidate => candidate === "@CDAS_BINARY_DIR@" || candidate.startsWith("@CDAS_BINARY_DIR@/") || boundDirectory(candidate)))) return reject("CMake include directories must be bound source directories, generated build directories, or approved image development headers");
    }
    if (command.name === "set_target_properties") {
      const target = a[0] ?? "", values = a.slice(2);
      if (!targets.has(target) || a[1] !== "PROPERTIES" || !values.length || values.length % 2 !== 0) return reject("CMake target properties require one bound target and literal property pairs");
      for (let i = 0; i < values.length; i += 2) {
        const key = values[i]!, value = values[i + 1]!;
        if (key === "PREFIX" ? value !== "" : key === "SUFFIX" ? ![".so", ".node"].includes(value) : true) return reject("Only empty module prefixes and fixed native module suffixes are supported CMake target properties");
      }
    }
    if (command.name === "add_test") {
      const pythonSource = pythonTestSource(command);
      if (!(a.length >= 4 && a[0] === "NAME" && a[2] === "COMMAND" && targets.has(a[3]!)) && !(pythonSource && localSource(pythonSource))) {
        return reject("CMake tests require a bound local target or an explicit, bound Python script");
      }
    }
  }
  const evidence = [{ path: manifest, digest: entry.digest, key: "" }];
  if (preset.status === "available" || preset.status === "ambiguous") {
    const digest = inventory.entries.find(e => e.path === preset.path && e.status === "available")?.digest;
    if (!digest) return reject("Selected CMake preset has no bound source identity");
    evidence.push({ path: preset.path, digest, key: "" });
  }
  const dependencies: Dependency[] = [];
  for (const command of commands) {
    if (command.name !== "find_package" || inactivePlatformLines.has(command.line) || command.args.join(" ") === "Threads MODULE REQUIRED") continue;
    const port = CMAKE_VCPKG_PORTS.get((command.args[0] ?? "").toLowerCase());
    if (!port) return reject(`No CDAS native package provider is established for ${command.args[0] ?? "an unspecified package"}`);
    supportedPorts.add(port);
    if (!dependencies.some(dependency => dependency.name === port)) dependencies.push({ name: port, relationship: "direct", constraint: null, version: null, integrity: null, location: null, evidence: evidence[0]! });
  }
  defaultLogger.event("dede.cmake.provider_mapping", { manifest, packages: dependencies.map(dependency => dependency.name), closure: "bounded CMake syntax with CDAS vcpkg provider mapping" }, "DEBUG");
  return { ok: true, dependencies, evidence };
}

/** Local, self-contained GNU Make projects only. Makefiles invoking pkg-config,
 * external package managers, or network downloaders remain blockers. */
export function collectMakeDependencies(manifest: string, inventory: Inventory, texts: ReadonlyMap<string, string>, targetPlatform: "linux" | "windows" = "linux"):
  { ok: true; dependencies: Dependency[]; evidence: SourceReference[] } | { ok: false; reason: string } {
  const reject = (reason: string) => ({ ok: false as const, reason });
  const entry = inventory.entries.find(e => e.path === manifest);
  const text = texts.get(manifest);
  if (!entry?.digest || text === undefined) return reject("Make manifest has no readable source identity");
  const baseName = posix.basename(manifest);
  const directory = manifest.slice(0, -baseName.length);
  const ancestors = ["", ...directory.split("/").filter(Boolean).map((_, i, parts) => `${parts.slice(0, i + 1).join("/")}/`)];
  if (inventory.entries.some(e => ancestors.some(dir => ["vcpkg.json", "conanfile.txt", "conanfile.py"].includes(e.path.slice(dir.length)) && e.path.startsWith(dir)))) {
    return reject("Native package-manager configuration requires bound dependency resolution");
  }
  const activeText = makeTextForPlatform(text, targetPlatform);
  if (/\b(?:pkg-config|curl|wget|git\s+clone|apt-get|pip3?\s+install|npm\s+install)\b/.test(activeText)) {
    return reject("External native dependencies or network commands in Makefile require bound dependency resolution");
  }
  return { ok: true, dependencies: [], evidence: [{ path: manifest, digest: entry.digest, key: "" }] };
}

/**
 * Retain only Makefile lines whose OS condition is not proven false for the
 * selected build platform. This deliberately recognizes literal `$(OS)`
 * comparisons only; shell expressions, Make variables and other conditions
 * remain conservative and visible to dependency analysis.
 */
function makeTextForPlatform(text: string, targetPlatform: "linux" | "windows"): string {
  type State = "active" | "inactive" | "unknown";
  const lines = text.split(/\r?\n/);
  const stack: Array<{ parent: State; branch: State; knownCondition: boolean | null }> = [];
  let state: State = "active";
  const kept: string[] = [];
  const knownHost = (value: string): boolean | null => {
    const normalized = value.toLowerCase();
    if (["windows_nt", "windows", "win32", "win64"].includes(normalized)) return targetPlatform === "windows";
    if (["linux", "gnu/linux"].includes(normalized)) return targetPlatform === "linux";
    return null;
  };
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, "");
    const start = /^\s*(ifeq|ifneq)\s*\(\s*\$\(OS\)\s*,\s*([^,)]+)\s*\)\s*$/i.exec(line);
    if (start) {
      const parentState: State = state;
      const equal = knownHost(start[2]!.trim());
      const condition = equal === null ? null : /^ifeq$/i.test(start[1]!) ? equal : !equal;
      const branch: State = parentState === "inactive" || condition === false ? "inactive" : parentState === "active" && condition === true ? "active" : "unknown";
      stack.push({ parent: parentState, branch, knownCondition: condition });
      state = branch;
      continue;
    }
    if (/^\s*else\b/.test(line)) {
      const frame = stack.at(-1);
      if (frame) {
        const inverted = frame.knownCondition === null ? "unknown" : frame.knownCondition ? "inactive" : "active";
        state = frame.parent === "inactive" || inverted === "inactive" ? "inactive" : frame.parent === "active" ? inverted : "unknown";
      }
      continue;
    }
    if (/^\s*endif\b/.test(line)) {
      const frame = stack.pop();
      if (frame) state = frame.parent;
      continue;
    }
    if (state !== "inactive") kept.push(line);
  }
  return kept.join("\n");
}

/** A deliberately bounded SDK-style NuGet collector. Never evaluates MSBuild. */
export function collectDotnetDependencies(manifest: string, inventory: Inventory, texts: ReadonlyMap<string, string>):
  { ok: true; dependencies: Dependency[]; evidence: SourceReference[] } | { ok: false; reason: string } {
  const xml = texts.get(manifest)?.replace(/<!--[\s\S]*?-->/g, "");
  if (!xml) return { ok: false, reason: "Project manifest is not readable" };
  const directory = manifest.includes("/") ? manifest.slice(0, manifest.lastIndexOf("/") + 1) : "";
  const ancestors = ["", ...directory.split("/").filter(Boolean).map((_, i, parts) => `${parts.slice(0, i + 1).join("/")}/`)];
  if (/<Import\b|<Choose\b|\bCondition\s*=|\$\(|<PackageReference\b[^>]*\b(?:Update|Remove)\s*=|<NuGetLockFilePath\b/i.test(xml)
    || ancestors.some(dir => ["Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "NuGet.Config", "nuget.config"].some(name => inventory.entries.some(e => e.path === dir + name)))) {
    return { ok: false, reason: "Imported, conditional, central or custom NuGet configuration needs source-bound dependency resolution" };
  }
  const references = [...xml.matchAll(/<PackageReference\b([^>]*)>/gi)];
  const names: string[] = [];
  const declaredVersions = new Map<string, string>();
  for (const reference of references) {
    const name = /\bInclude\s*=\s*["']([A-Za-z0-9._-]+)["']/i.exec(reference[1]!)?.[1];
    const version = /\bVersion\s*=\s*["']([0-9][A-Za-z0-9.+-]*)["']/i.exec(reference[1]!)?.[1];
    if (!name || !version) return { ok: false, reason: "PackageReference requires literal Include and exact Version attributes" };
    names.push(name.toLowerCase());
    const previous = declaredVersions.get(name.toLowerCase());
    if (previous && previous !== version.toLowerCase()) return { ok: false, reason: "Conflicting literal NuGet versions require resolution" };
    declaredVersions.set(name.toLowerCase(), version.toLowerCase());
  }
  const lockPath = `${directory}packages.lock.json`, lockText = texts.get(lockPath);
  const manifestEntry = inventory.entries.find(e => e.path === manifest);
  const evidence: SourceReference[] = manifestEntry?.digest ? [{ path: manifest, digest: manifestEntry.digest, key: "" }] : [];
  if (lockText === undefined) return names.length ? { ok: false, reason: "Declared NuGet dependencies require a bound packages.lock.json" } : { ok: true, dependencies: [], evidence };
  const lock = parseNugetPackageLock(lockText, xml);
  if (!lock.ok) return { ok: false, reason: lock.reasons.join("; ") };
  const entry = inventory.entries.find(e => e.path === lockPath);
  if (!entry?.digest) return { ok: false, reason: "NuGet lock has no source digest" };
  const ref: SourceReference = { path: lockPath, digest: entry.digest, key: "/dependencies" };
  evidence.push(ref);
  // The shared parser checks double-quoted references. Check every literal here,
  // including single-quoted XML, before publishing the normalized lock entries.
  if (names.some(name => !lock.packages.some(pkg => pkg.name.toLowerCase() === name))) return { ok: false, reason: "NuGet lock omits a declared package" };
  if (lock.packages.some(pkg => declaredVersions.has(pkg.name.toLowerCase()) && declaredVersions.get(pkg.name.toLowerCase()) !== pkg.version.toLowerCase())) return { ok: false, reason: "NuGet lock version differs from the literal declaration" };
  return { ok: true, evidence, dependencies: lock.packages.map(pkg => ({ name: pkg.name, version: pkg.version,
    constraint: null, relationship: names.includes(pkg.name.toLowerCase()) ? "direct" : "transitive",
    integrity: `sha512-${Buffer.from(pkg.sha512, "hex").toString("base64")}`, location: null, resolvedSource: pkg.url, evidence: ref })) };
}

export function collectPythonDependencies(manifest: string, locks: readonly string[], inventory: Inventory, texts: ReadonlyMap<string, string>):
  { ok: true; dependencies: Dependency[]; evidence: SourceReference[]; lock: SourceReference | null } | { ok: false; reason: string } {
  const directory = manifest.includes("/") ? manifest.slice(0, manifest.lastIndexOf("/") + 1) : "";
  const read = (path: string) => texts.has(path) ? Buffer.from(texts.get(path)!) : null;
  const runtime = resolvePythonRuntime(path => read(directory + path));
  const image = PYTHON_IMAGES.find(i => i.python === runtime.python);
  if (!image) return { ok: false, reason: "Python dependency collection requires one bound lock and a resolved interpreter image" };
  if (locks.length === 0 && manifest.endsWith("pyproject.toml")) {
    const emptyPlan = { format: "requirements" as const, path: manifest, sha256: "", groups: [], packages: [], notes: [] };
    const gaps = validatePythonProjectLock(manifest, emptyPlan, read, image);
    const hasRequirements = [...texts.entries()].some(([p, body]) =>
      p.startsWith(directory) && !p.slice(directory.length).includes("/") && /^requirements[^/]*\.txt$/i.test(p.slice(directory.length))
      && body.split(/\r?\n/).some(line => { const s = line.trim(); return s.length > 0 && !s.startsWith("#"); }),
    );
    if (gaps.length === 0 && !hasRequirements) {
      const manifestEntry = inventory.entries.find(e => e.path === manifest);
      const evidence: SourceReference[] = manifestEntry?.digest ? [{ path: manifest, digest: manifestEntry.digest, key: "" }] : [];
      return { ok: true, dependencies: [], evidence, lock: null };
    }
  }
  if (locks.length !== 1) return { ok: false, reason: "Python dependency collection requires one bound lock and a resolved interpreter image" };
  const result = readLockfile(locks[0]!, read, image);
  if (!result.ok) return { ok: false, reason: result.reasons.join("; ") };
  const gaps = validatePythonProjectLock(manifest, result.plan, read, image);
  if (gaps.length) return { ok: false, reason: gaps.join("; ") };
  const entry = inventory.entries.find(e => e.path === locks[0]);
  if (!entry?.digest) return { ok: false, reason: "Python lock has no source identity" };
  const ref: SourceReference = { path: locks[0]!, digest: entry.digest, key: "" };
  const dependencies: Dependency[] = [];
  for (const pkg of result.plan.packages) {
    const choice = chooseArtifact(pkg, image);
    if (!choice.ok || choice.kind !== "wheel" || !choice.file.url) return { ok: false, reason: `${pkg.name} requires compatible wheel acquisition metadata` };
    dependencies.push({ name: pkg.name, relationship: "transitive", constraint: null, version: pkg.version,
      integrity: `sha256-${Buffer.from(choice.file.sha256, "hex").toString("base64")}`, location: null, resolvedSource: choice.file.url, evidence: ref });
  }
  return { ok: true, dependencies, evidence: [ref], lock: ref };
}
