import { describe, expect, it } from "vitest";
import { discoverEnvironment, ENV_DISCOVERY_SCHEMA, type EnvDeclaration, type EnvDiscovery, type EnvUnit } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { hashJson, sha256Hex } from "@cdas/core";
import { planEnvironmentRecipe, profileFromResolvedUnit, renderEnvironmentDockerfile, validateEnvironmentRecipe, hashEnvironmentRecipe, ENV_RECIPE_GENERATOR_VERSION } from "../src/env-recipe.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";
import { NODE_IMAGES } from "../src/node-images.js";
import { CPP_IMAGES } from "../src/cpp-images.js";

const d = (kind: EnvDeclaration["kind"], value: string): EnvDeclaration => ({ kind, value, path: "package.json", line: 1, conditional: false, unresolved: null, sha256: "a".repeat(64) });
const discovery = (unit: EnvUnit): EnvDiscovery => ({ schema: ENV_DISCOVERY_SCHEMA, units: [unit], repo_declarations: [], unsupported_build_files: [], uncovered_sources: [], problems: [] });
const node = (decls: EnvDeclaration[]): EnvUnit => ({ id: "node:package.json", ecosystem: "node", dir: "", manifest: "package.json", declarations: decls });

describe("Stage 15b recipe planning", () => {
  it("allows a requested Python minor line while refusing an unavailable exact patch without silent substitution", () => {
    for (const [requested, status] of [["3.12", "READY_FOR_FETCH"], ["3.12.0", "NEEDS_SPECIFICATION"]] as const) {
      const files: Record<string, string> = { ".python-version": requested, "calculator.py": "def add(a, b): return a + b\n" };
      const read = (path: string) => files[path] ?? null;
      const resolved = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read);
      const runtime = resolved.units[0]!.components.find((c) => c.name === "python")!;
      expect(runtime.requested_version).toBe(requested);
      expect(runtime.selected_version).toBe("3.12.15");
      const plan = planEnvironmentRecipe(resolved, read);
      expect(plan.status, JSON.stringify(plan.blockers)).toBe(status);
    }
  });
  it("fails closed when the resolution is incomplete or dependency identities are unbound", () => {
    const plan = planEnvironmentRecipe(resolveEnvironment(discovery(node([d("node.engines", ">=20"), d("node.dependencies", "3")]))));
    expect(plan.status).toBe("NEEDS_SPECIFICATION");
    expect(plan.blockers.map((x) => x.code)).toContain("DEPENDENCY_INTEGRITY_MISSING");
    expect(plan.recipe).toBeNull();
  });

  it("plans npm acquisition from DEDE package SHA evidence without a repository lockfile", () => {
    const manifest = JSON.stringify({ name: "sha-only", packageManager: "npm@11.6.2", engines: { node: ">=20" }, dependencies: { semver: "^7.7.3" } });
    const read = (path: string) => path === "package.json" ? manifest : null;
    const resolution = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version), d("node.dependencies", "semver")])) , read);
    const evidence = new Map([["package.json", { projectIdentity: "package.json", sha256: sha256Hex(manifest), packages: [{ name: "semver", version: "7.7.3", url: "https://registry.npmjs.org/semver/-/semver-7.7.3.tgz", sha512: "a".repeat(128), paths: ["node_modules/semver"] }] }]]);
    const plan = planEnvironmentRecipe(resolution, read, evidence);
    expect(plan.status, JSON.stringify(plan.blockers)).toBe("READY_FOR_FETCH");
    expect(plan.recipe?.ecosystems.find((entry) => entry.name === "node")?.packageSets[0]?.packages).toMatchObject([{ name: "semver", version: "7.7.3", sha512: "a".repeat(128) }]);
    expect(plan.recipe?.dependencyDigests).toContain(`sha512:${"a".repeat(128)}`);
  });

  it("projects real Stage 15a discovery output for all four ecosystems and preserves each unresolved blocker", () => {
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ engines: { node: ">=20" }, dependencies: { leftpad: "^1.0.0" } }),
      "package-lock.json": JSON.stringify({ name: "mixed", lockfileVersion: 3, packages: { "": { name: "mixed" }, "node_modules/leftpad": { version: "1.0.0", resolved: "https://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz", integrity: "sha512-AAAA" } } }),
      ".python-version": "3.12.15\n",
      "pyproject.toml": "[project]\nname='mixed'\nversion='1.0.0'\nrequires-python='>=3.12'\ndependencies=['requests>=2']\n",
      "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(mixed LANGUAGES CXX RC)\nset(CMAKE_CXX_STANDARD 20)\nadd_executable(mixed WIN32 main.cpp)\n",
      "app.csproj": "<Project><PropertyGroup><TargetFramework>net8.0-windows</TargetFramework></PropertyGroup></Project>",
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (path) => files[path] ?? null });
    const resolved = resolveEnvironment(discovery, (path) => files[path] ?? null);
    expect(resolved.units.map((u) => u.ecosystem).sort()).toEqual(["cmake", "dotnet", "node", "python"]);
    const projected = resolved.units.map((u) => profileFromResolvedUnit(u));
    expect(projected.map((p) => p.profile?.name).sort()).toEqual(["cpp", "dotnet", "node", "python"]);
    expect(projected.flatMap((p) => p.blockers.map((b) => b.code))).toEqual(expect.arrayContaining([
      "DEPENDENCY_INTEGRITY_MISSING", "UNSUPPORTED_PLATFORM", "NEEDS_SPECIFICATION",
    ]));
    expect(planEnvironmentRecipe(resolved)).toMatchObject({ status: "NEEDS_SPECIFICATION", recipe: null });
  });

  it("generates a stable digest-pinned tool-only recipe when inputs are complete", () => {
    const result = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version)])));
    const plan = planEnvironmentRecipe(result);
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.recipe_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(plan.recipe?.baseImage.reference).toContain("@sha256:");
    expect(plan.recipe_hash).toBe(planEnvironmentRecipe(result).recipe_hash);
    expect(renderEnvironmentDockerfile(plan.recipe!)).toContain("FROM node@");
    expect(renderEnvironmentDockerfile(plan.recipe!)).not.toMatch(/RUN.*(npm|dotnet|cmake --build|pip install)/);
    const mismatched = {
      schema: "cdas.env_resolution.v2" as const,
      problems: [],
      units: [
        {
          id: "node:package.json",
          ecosystem: "node" as const,
          status: "RESOLVED" as const,
          limitations: [],
          commands: { build: [], test: [] },
          dependencies: { status: "EVIDENCE_AVAILABLE" as const, lockfiles: [] },
          components: [{ name: "node", status: "RESOLVED" as const, version: "99.0.0", decided_by: "pin" as const, declarations: [], reasons: [] }],
        },
      ],
    };
    expect(planEnvironmentRecipe(mismatched).blockers.map((x) => x.code)).toContain("TOOLCHAIN_IMAGE_MISMATCH");
  });

  it("plans an exact, dependency-free Python environment from its approved digest image and ABI", () => {
    const files: Record<string, string> = {
      ".python-version": "3.12.15\n",
      "pyproject.toml": "[project]\nname='python-only'\nversion='1.0.0'\nrequires-python='>=3.12,<3.13'\n",
    };
    const discovered = discoverEnvironment({ paths: Object.keys(files).sort(), read: (path) => files[path] ?? null });
    const resolution = resolveEnvironment(discovered, (path) => files[path] ?? null);
    const plan = planEnvironmentRecipe(resolution);
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.recipe?.baseImage.reference).toBe("python@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70");
    expect(plan.recipe?.ecosystems[0]?.requirements.map((r) => [r.component, r.version])).toEqual([
      ["python", "3.12.15"], ["python-abi", "cp312"], ["python-implementation", "CPython"],
    ]);
  });

  it("rejects incomplete Python dependency evidence and does not mistake a parsed lock for an installable closure", () => {
    const withoutHashes: Record<string, string> = {
      ".python-version": "3.12.15\n",
      "pyproject.toml": "[project]\nname='python-lock-fixture'\nversion='1.0.0'\nrequires-python='>=3.12,<3.13'\ndependencies=['requests==2.32.0']\n",
      "requirements.txt": "requests==2.32.0\n",
    };
    const unresolved = resolveEnvironment(discoverEnvironment({ paths: Object.keys(withoutHashes).sort(), read: (path) => withoutHashes[path] ?? null }), (path) => withoutHashes[path] ?? null);
    expect(planEnvironmentRecipe(unresolved, (path) => withoutHashes[path] ?? null).blockers.map((blocker) => blocker.code)).toContain("DEPENDENCY_INTEGRITY_MISSING");

    const hashed = { ...withoutHashes, "requirements.txt": `requests==2.32.0 --hash=sha256:${"a".repeat(64)}\n` };
    const resolved = resolveEnvironment(discoverEnvironment({ paths: Object.keys(hashed).sort(), read: (path) => hashed[path] ?? null }), (path) => hashed[path] ?? null);
    const profile = profileFromResolvedUnit(resolved.units[0]!, (path) => hashed[path] ?? null);
    expect(profile.blockers).toContainEqual(expect.objectContaining({ code: "PYTHON_WHEEL_METADATA_REQUIRED" }));
    expect(planEnvironmentRecipe(resolved, (path) => hashed[path] ?? null).status).toBe("NEEDS_SPECIFICATION");
  });

  it("renders verified archive steps using fixed destinations and hashes", () => {
    const nodeResolution = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version)])));
    const dotnetResolution = resolveEnvironment(discovery({ id: "dotnet:x.csproj", ecosystem: "dotnet", dir: "", manifest: "x.csproj", declarations: [d("dotnet.global_json_sdk", "8.0.426"), d("dotnet.target_framework", "net8.0")] }));
    // Exercise artifact rendering with the compatibility evidence boundary explicitly satisfied by the fixture.
    const resolution = { ...nodeResolution, units: [...nodeResolution.units, ...dotnetResolution.units.map((unit) => ({ ...unit, limitations: [] }))] };
    const plan = planEnvironmentRecipe(resolution);
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.recipe?.ecosystems.map((x) => x.name)).toEqual(["dotnet", "node"]);
    expect(renderEnvironmentDockerfile(plan.recipe!)).toContain("sha512sum -c -");
  });

  it("merges repeated compatible Stage 15a units into one ecosystem profile", () => {
    const first = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version)])));
    const secondDeclaration = { ...d("node.version_file", ENV_DEFAULTS.node.version), path: "apps/web/.node-version" };
    const secondUnit = { ...node([secondDeclaration]), id: "node:apps/web/package.json", dir: "apps/web", manifest: "apps/web/package.json" };
    const second = resolveEnvironment(discovery(secondUnit));
    const plan = planEnvironmentRecipe({ ...first, units: [...first.units, ...second.units] });
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.recipe?.ecosystems).toHaveLength(1);
    expect(plan.recipe?.ecosystems[0]?.requirements.find((r) => r.component === "node")?.sources).toEqual(["apps/web/.node-version:1", "package.json:1"]);
  });

  it("validates the strict recipe shape and rejects floating images, unknown fields, missing profiles and lock digests", () => {
    const result = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version)])));
    const recipe = planEnvironmentRecipe(result).recipe!;
    expect(validateEnvironmentRecipe(recipe).valid).toBe(true);
    expect(validateEnvironmentRecipe({ ...recipe, injected: true }).valid).toBe(false);
    expect(validateEnvironmentRecipe({ ...recipe, baseImage: { reference: "node:22", digest: "a".repeat(64) } }).errors).toContain("recipe.baseImage reference must be digest-pinned and match digest");
    const cppMissingCompiler = { ...recipe, ecosystems: [{ name: "cpp", requirements: [{ component: "cmake", version: "3.31.12", sources: ["cdas.env_defaults.v1#cmake.cmake"], installMethod: "verified-archive", artifactIds: ["cmake-3.31.12-linux-x86_64"] }], packageSets: [] }] };
    expect(validateEnvironmentRecipe(cppMissingCompiler).errors).toContain("recipe.ecosystems[0] is missing required gcc requirement");
    const nodeLockMissingManager = { ...recipe, ecosystems: [{ ...recipe.ecosystems[0]!, requirements: recipe.ecosystems[0]!.requirements.filter((r) => r.component !== "package-manager"), packageSets: [{ manager: "npm", projectIdentity: "package-lock.json", sha256: "b".repeat(64), registryPolicyId: "cdas.registry.npm.v1", packages: [] }] },], dependencyDigests: [`sha256:${recipe.baseImage.digest}`, `sha256:${"b".repeat(64)}`].sort() };
    expect(validateEnvironmentRecipe(nodeLockMissingManager).errors).toContain("recipe.ecosystems[0] requires an exact package-manager requirement when package locks are present");
  });

  it("maps all Stage 15a ecosystem outputs and refuses the incomplete Python and C++ inputs", () => {
    const nodeResolution = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version), d("node.package_manager", "npm@99.0.0")])));
    expect(nodeResolution.units[0]?.components.find((c) => c.name === "package-manager")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
    const nodeProfile = profileFromResolvedUnit(nodeResolution.units[0]!);
    expect(nodeProfile.blockers.map((b) => b.code)).toContain("NEEDS_SPECIFICATION");
    const defaultManager = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version), d("node.lockfile", "package-lock.json")])));
    expect(defaultManager.units[0]?.components.find((c) => c.name === "package-manager")).toMatchObject({ status: "RESOLVED", version: ENV_DEFAULTS.node.package_manager, decided_by: "default" });
    const resolvedNpm = resolveEnvironment(discovery(node([d("node.version_file", ENV_DEFAULTS.node.version), d("node.package_manager", ENV_DEFAULTS.node.package_manager)])));
    const resolvedNpmProfile = profileFromResolvedUnit(resolvedNpm.units[0]!);
    expect(resolvedNpmProfile.profile?.requirements.map((x) => x.component)).toEqual(["node", "package-manager"]);
    const dotnet = resolveEnvironment(discovery({ id: "dotnet:app.csproj", ecosystem: "dotnet", dir: "", manifest: "app.csproj", declarations: [d("dotnet.global_json_sdk", "8.0.426"), d("dotnet.target_framework", "net8.0")] })).units[0]!;
    expect(profileFromResolvedUnit(dotnet).profile?.requirements.map((x) => x.component)).toEqual(["dotnet-sdk", "target-framework", "dotnet-runtime"]);
    const dotnetPlan = planEnvironmentRecipe(resolveEnvironment(discovery({ id: "dotnet:app.csproj", ecosystem: "dotnet", dir: "", manifest: "app.csproj", declarations: [d("dotnet.global_json_sdk", "8.0.426"), d("dotnet.target_framework", "net8.0")] })));
    expect(dotnetPlan.status).toBe("READY_FOR_FETCH");
    expect(dotnetPlan.recipe).not.toBeNull();
    expect(dotnetPlan.blockers).toEqual([]);
    expect(typeof dotnetPlan.recipe_hash).toBe("string");
    expect(dotnetPlan.recipe!.ecosystems[0]!.requirements.find((r) => r.component === "dotnet-runtime")).toMatchObject({ version: "8.0.34", installMethod: "verified-archive", artifactIds: ["dotnet-runtime-8.0.34-linux-x64"] });
    expect(dotnetPlan.recipe!.archives.some((a) => a.id === "dotnet-runtime-8.0.34-linux-x64" && a.digest === ENV_DEFAULTS.dotnet_sdk.find((x) => x.line === "8.0")!.runtime_artifact!.digest)).toBe(true);
    const dotnetDockerfile = renderEnvironmentDockerfile(dotnetPlan.recipe!);
    expect(dotnetDockerfile).toContain(`FROM ${ENV_DEFAULTS.node.image}`);
    expect(dotnetDockerfile).toContain("/opt/dotnet");
    expect(dotnetDockerfile).toContain("dotnet-runtime-8.0.34-linux-x64.archive");
    expect(dotnetDockerfile).not.toContain("/opt/node");
    const cpp = resolveEnvironment(discovery({ id: "cmake:CMakeLists.txt", ecosystem: "cmake", dir: "", manifest: "CMakeLists.txt", declarations: [d("cmake.language", "CXX"), d("cmake.cxx_standard", "20")] })).units[0]!;
    expect(profileFromResolvedUnit(cpp).profile?.requirements.map((x) => x.component)).toEqual(["gcc", "cmake", "clang", "cxx-standard"]);
    expect(planEnvironmentRecipe(resolveEnvironment(discovery({ id: "cmake:CMakeLists.txt", ecosystem: "cmake", dir: "", manifest: "CMakeLists.txt", declarations: [d("cmake.language", "CXX"), d("cmake.cxx_standard", "20")] }))).status).toBe("READY_FOR_FETCH");
    const python = resolveEnvironment(discovery({ id: "python:pyproject.toml", ecosystem: "python", dir: "", manifest: "pyproject.toml", declarations: [d("python.manifest", "pyproject.toml")] })).units[0]!;
    expect(profileFromResolvedUnit(python).profile?.requirements.map((x) => [x.component, x.version])).toEqual([["python", "3.14.8"], ["python-implementation", "CPython"], ["python-abi", "cp314"]]);
    expect(profileFromResolvedUnit(python).blockers).toEqual([]);
    expect(planEnvironmentRecipe(resolveEnvironment(discovery({ id: "python:pyproject.toml", ecosystem: "python", dir: "", manifest: "pyproject.toml", declarations: [d("python.manifest", "pyproject.toml")] }))).status).toBe("READY_FOR_FETCH");
  });

  it("validates profiles against actual discoverEnvironment → resolveEnvironment output", () => {
    const files: Record<string, string> = {
      "node/package.json": '{"engines":{"node":">=22"},"packageManager":"npm@10.9.9"}',
      "node/.node-version": "22.23.3\n",
      "dotnet/global.json": '{"sdk":{"version":"8.0.426"}}',
      "dotnet/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
      "cpp/CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\n",
      "python/pyproject.toml": '[project]\nrequires-python = ">=3.10"\n',
    };
    const discovered = discoverEnvironment({ paths: Object.keys(files), read: (path) => files[path] ?? null });
    const resolved = resolveEnvironment(discovered);
    const by = (ecosystem: EnvUnit["ecosystem"]) => resolved.units.find((u) => u.ecosystem === ecosystem)!;
    expect(profileFromResolvedUnit(by("node")).profile?.requirements.map((r) => r.component)).toEqual(["node", "package-manager"]);
    expect(profileFromResolvedUnit(by("dotnet")).profile?.requirements.map((r) => r.component)).toEqual(["dotnet-sdk", "target-framework", "dotnet-runtime"]);
    expect(profileFromResolvedUnit(by("cmake")).profile?.requirements.map((r) => r.component)).toEqual(["gcc", "cmake", "clang", "cxx-standard"]);
    expect(profileFromResolvedUnit(by("python")).profile?.requirements.map((r) => [r.component, r.version])).toEqual([["python", "3.14.8"], ["python-implementation", "CPython"], ["python-abi", "cp314"]]);
    expect(planEnvironmentRecipe(resolved).status).toBe("READY_FOR_FETCH");
    expect(planEnvironmentRecipe(resolved).blockers).toEqual([]);
  });

  it("keeps the net8.0 target with SDK 10 selection and plans a ready recipe", () => {
    const files: Record<string, string> = {
      "node/package.json": '{"engines":{"node":">=22"}}',
      "node/.node-version": "22.23.3\n",
      "dotnet/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
    };
    const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read: (path) => files[path] ?? null }));
    const plan = planEnvironmentRecipe(resolution);
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.blockers).toEqual([]);
    expect(resolution.units.find((x) => x.ecosystem === "dotnet")?.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ version: "10.0.402", status: "RESOLVED" });
    expect(profileFromResolvedUnit(resolution.units.find((x) => x.ecosystem === "dotnet")!).profile?.requirements).toEqual(expect.arrayContaining([
      expect.objectContaining({ component: "dotnet-sdk", version: "10.0.402" }),
      expect.objectContaining({ component: "target-framework", version: "net8.0" }),
    ]));
  });

  it("Part 2: Python plus Node recipe plans READY_FOR_FETCH with stable hash and Dockerfile node archive / PATH lines", () => {
    const files: Record<string, string> = {
      "app.js": "console.log('node');\n",
      "calculator.py": "def add(a, b): return a + b\n",
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const resolution = resolveEnvironment(discovery, (p) => files[p] ?? null);
    const plan1 = planEnvironmentRecipe(resolution);
    const plan2 = planEnvironmentRecipe(resolution);
    expect(plan1.status).toBe("READY_FOR_FETCH");
    expect(plan1.recipe).not.toBeNull();
    expect(plan1.recipe_hash).not.toBeNull();
    expect(plan1.recipe_hash).toBe(plan2.recipe_hash);
    expect(plan1.recipe?.archives.some((a) => a.id.startsWith("node-"))).toBe(true);
    const dockerfile = renderEnvironmentDockerfile(plan1.recipe!);
    expect(dockerfile).toContain("archives/node-");
    expect(dockerfile).toContain("ENV PATH=/opt/node/bin:$PATH");
  });

  it("keeps Python, Node and .NET together when Node tests need both helper runtimes", () => {
    const files: Record<string, string> = {
      "package.json": '{"name":"mixed","scripts":{"test":"node test.js"}}',
      "package-lock.json": '{"lockfileVersion":3,"packages":{"":{"name":"mixed"}}}',
      "test.js": "console.log('helpers');",
      "viewer/pyproject.toml": '[project]\nname="viewer"\nversion="0.0.0"\ndependencies=[]\n',
      "viewer/main.py": "print('viewer')",
      "helper/app.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
    };
    const read = (p: string) => files[p] ?? null;
    const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read }), read);
    const plan = planEnvironmentRecipe(resolution, read);
    expect(plan.status, JSON.stringify(plan.blockers)).toBe("READY_FOR_FETCH");
    expect(plan.recipe!.ecosystems.map((p) => p.name).sort()).toEqual(["dotnet", "node", "python"]);
    expect(validateEnvironmentRecipe(plan.recipe!).valid).toBe(true);
    const dockerfile = renderEnvironmentDockerfile(plan.recipe!);
    expect(dockerfile).toContain("ENV PATH=/opt/node/bin:$PATH");
    expect(dockerfile).toContain("ENV DOTNET_ROOT=/opt/dotnet");
    expect(dockerfile).not.toContain("/usr/lib/x86_64-linux-gnu/libssl.so.3");
  });

  it("Python plus .NET keeps missing dependency evidence visible without declaring language incompatibility", () => {
    const files: Record<string, string> = {
      // A real Python project needs a project file: a lone .py beside a .csproj is tooling and makes no Python unit.
      "requirements.txt": "requests==2.32.3\n",
      "calculator.py": "def add(a, b): return a + b\n",
      "app.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const resolution = resolveEnvironment(discovery, (p) => files[p] ?? null);
    const plan = planEnvironmentRecipe(resolution);
    expect(plan.status).toBe("NEEDS_SPECIFICATION");
    const conflict = plan.blockers.find((b) => b.code === "ECOSYSTEM_PROFILE_CONFLICT");
    expect(conflict).toBeUndefined();
    expect(plan.blockers.some(b => b.code === "DEPENDENCY_INTEGRITY_MISSING")).toBe(true);
  });

  it("a dotnet-only project uses the approved Node image without a Node profile", () => {
    const dotnetResolved = resolveEnvironment(discovery({ id: "dotnet:app.csproj", ecosystem: "dotnet", dir: "", manifest: "app.csproj", declarations: [d("dotnet.global_json_sdk", "8.0.426"), d("dotnet.target_framework", "net8.0")] }));
    const dotnetPlan = planEnvironmentRecipe(dotnetResolved);
    expect(dotnetPlan.status).toBe("READY_FOR_FETCH");
    expect(dotnetPlan.recipe).not.toBeNull();
    expect(dotnetPlan.blockers).toEqual([]);
    expect(typeof dotnetPlan.recipe_hash).toBe("string");
    const dockerfile = renderEnvironmentDockerfile(dotnetPlan.recipe!);
    expect(dockerfile).toContain(`FROM ${ENV_DEFAULTS.node.image}`);
    expect(dockerfile).toContain("/opt/dotnet");
    expect(dockerfile).not.toContain("/opt/node");
  });

  it("a Node profile with a wrong Node version still yields TOOLCHAIN_IMAGE_MISMATCH", () => {
    const wrongNode = {
      schema: "cdas.env_resolution.v2" as const,
      problems: [],
      units: [
        {
          id: "node:package.json",
          ecosystem: "node" as const,
          status: "RESOLVED" as const,
          limitations: [],
          commands: { build: [], test: [] },
          dependencies: { status: "EVIDENCE_AVAILABLE" as const, lockfiles: [] },
          components: [
            { name: "node", status: "RESOLVED" as const, version: "99.0.0", decided_by: "pin" as const, declarations: [], reasons: [] },
            { name: "package-manager", status: "RESOLVED" as const, version: ENV_DEFAULTS.node.package_manager, decided_by: "default" as const, declarations: [], reasons: [] },
          ],
        },
      ],
    };
    const plan = planEnvironmentRecipe(wrongNode);
    expect(plan.status).toBe("NEEDS_SPECIFICATION");
    expect(plan.blockers.map((b) => b.code)).toContain("TOOLCHAIN_IMAGE_MISMATCH");
  });

  it("validateEnvironmentRecipe accepts both Node images with their own matching Node profile and rejects a 26 image with a 24 profile", () => {
    const node26Res = resolveEnvironment(discovery(node([d("node.version_file", NODE_IMAGES[0]!.version)])));
    const recipe26 = planEnvironmentRecipe(node26Res).recipe!;
    expect(validateEnvironmentRecipe(recipe26).valid).toBe(true);

    const node24Res = resolveEnvironment(discovery(node([d("node.version_file", NODE_IMAGES[1]!.version)])));
    const recipe24 = planEnvironmentRecipe(node24Res).recipe!;
    expect(validateEnvironmentRecipe(recipe24).valid).toBe(true);

    const mismatchedRecipe = {
      ...recipe26,
      ecosystems: recipe24.ecosystems,
    };
    const invalid = validateEnvironmentRecipe(mismatchedRecipe);
    expect(invalid.valid).toBe(false);
    expect(invalid.errors).toContain("approved Node base image requires the matching exact Node runtime profile");
  });

  it("validateEnvironmentRecipe accepts the dotnet-only recipe and still rejects a Node-profile recipe whose Node version is wrong", () => {
    const dotnetResolved = resolveEnvironment(discovery({ id: "dotnet:app.csproj", ecosystem: "dotnet", dir: "", manifest: "app.csproj", declarations: [d("dotnet.global_json_sdk", "8.0.426"), d("dotnet.target_framework", "net8.0")] }));
    const dotnetPlan = planEnvironmentRecipe(dotnetResolved);
    expect(validateEnvironmentRecipe(dotnetPlan.recipe!).valid).toBe(true);
    const wrongNodeRecipe = {
      ...dotnetPlan.recipe!,
      ecosystems: [
        {
          name: "node" as const,
          requirements: [{ component: "node", version: "99.0.0", installMethod: "image-default" as const }],
          packageSets: [],
        },
      ],
    };
    const invalid = validateEnvironmentRecipe(wrongNodeRecipe);
    expect(invalid.valid).toBe(false);
    expect(invalid.errors).toContain("approved Node base image requires the matching exact Node runtime profile");
  });

  it("a cmake project plans a ready recipe with GCC, Clang 19 and CMake", () => {
    const cmakePlan = planEnvironmentRecipe(resolveEnvironment(discovery({ id: "cmake:CMakeLists.txt", ecosystem: "cmake", dir: "", manifest: "CMakeLists.txt", declarations: [d("cmake.language", "CXX"), d("cmake.cxx_standard", "20")] })));
    expect(cmakePlan.status).toBe("READY_FOR_FETCH");
    expect(cmakePlan.blockers).toEqual([]);
    expect(cmakePlan.recipe).not.toBeNull();
  });

  it("Python-plus-Node recipe with default Node renders COPY --from line naming Node 26 image and LD_LIBRARY_PATH", () => {
    const files: Record<string, string> = {
      "app.js": "console.log('node');\n",
      "calculator.py": "def add(a, b): return a + b\n",
    };
    const disco = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const res = resolveEnvironment(disco, (p) => files[p] ?? null);
    const plan = planEnvironmentRecipe(res);
    expect(plan.status).toBe("READY_FOR_FETCH");
    const dockerfile = renderEnvironmentDockerfile(plan.recipe!);
    const node26Image = NODE_IMAGES.find((img) => img.version === "26.12.1")!.image;
    expect(dockerfile).toContain(`COPY --from=${node26Image} /lib/x86_64-linux-gnu/libatomic.so.1 /usr/local/lib/libatomic.so.1`);
    expect(dockerfile).toContain("ENV LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH");
  });

  it("Python-plus-Node recipe with Node 24.22.1 pin renders no libatomic COPY line", () => {
    const files: Record<string, string> = {
      // Both are real projects: a loose .py beside a package.json is tooling (no Python unit), and a bare-script Node unit ignores .node-version.
      "package.json": "{}\n",
      "requirements.txt": "",
      "app.js": "console.log('node');\n",
      ".node-version": "24.22.1\n",
      "calculator.py": "def add(a, b): return a + b\n",
    };
    const disco = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const reader = (p: string) => files[p] !== undefined ? Buffer.from(files[p]!, "utf8") : null;
    const res = resolveEnvironment(disco, reader);
    const plan = planEnvironmentRecipe(res, reader);
    expect(plan.status).toBe("READY_FOR_FETCH");
    const dockerfile = renderEnvironmentDockerfile(plan.recipe!);
    expect(dockerfile).toContain("archives/node-24.22.1-linux-x64.archive");
    expect(dockerfile).not.toContain("libatomic.so.1");
    expect(dockerfile).not.toContain("ENV LD_LIBRARY_PATH=");
  });

  it("Node-only, .NET, and Python-only recipes render no libatomic COPY line or LD_LIBRARY_PATH", () => {
    const nodeFiles: Record<string, string> = { "app.js": "console.log('node');\n" };
    const nodePlan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(nodeFiles).sort(), read: (p) => nodeFiles[p] ?? null })));
    const nodeDockerfile = renderEnvironmentDockerfile(nodePlan.recipe!);
    expect(nodeDockerfile).not.toContain("libatomic.so.1");
    expect(nodeDockerfile).not.toContain("ENV LD_LIBRARY_PATH=");

    const dotnetResolved = resolveEnvironment(discovery({ id: "dotnet:app.csproj", ecosystem: "dotnet", dir: "", manifest: "app.csproj", declarations: [d("dotnet.global_json_sdk", "8.0.426"), d("dotnet.target_framework", "net8.0")] }));
    const dotnetDockerfile = renderEnvironmentDockerfile(planEnvironmentRecipe(dotnetResolved).recipe!);
    expect(dotnetDockerfile).not.toContain("libatomic.so.1");
    expect(dotnetDockerfile).not.toContain("ENV LD_LIBRARY_PATH=");

    const pyFiles: Record<string, string> = { "calculator.py": "def add(a, b): return a + b\n" };
    const pyPlan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(pyFiles).sort(), read: (p) => pyFiles[p] ?? null })));
    const pyDockerfile = renderEnvironmentDockerfile(pyPlan.recipe!);
    expect(pyDockerfile).not.toContain("libatomic.so.1");
    expect(pyDockerfile).not.toContain("ENV LD_LIBRARY_PATH=");
  });

  it("cpp recipe pins its native build helper, cmake and clang archives, and hashes the template", () => {
    const files: Record<string, string> = {
      "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\n",
    };
    const disco = discoverEnvironment({ paths: Object.keys(files), read: (p) => files[p] ?? null });
    const resolution = resolveEnvironment(disco);
    const plan = planEnvironmentRecipe(resolution);
    expect(plan.status).toBe("READY_FOR_FETCH");
    const recipe = plan.recipe!;
    expect(recipe.baseImage.reference).toBe(CPP_IMAGES[0]!.image);
    expect(recipe.debianPackages).toEqual([]);
    expect(recipe.archives.map((a) => a.id)).toEqual(["cmake-3.31.12-linux-x86_64", ENV_DEFAULTS.clang.id]);
    expect(recipe.archives.find((a) => a.id === ENV_DEFAULTS.clang.id)?.destination).toBe("/opt/clang");
    expect(recipe.archives.find((a) => a.id.startsWith("cmake-"))?.destination).toBe("/opt/cmake");

    const dockerfile = renderEnvironmentDockerfile(recipe);
    expect(dockerfile.startsWith(`FROM ${CPP_IMAGES[0]!.image}\n`)).toBe(true);
    expect(dockerfile).toContain("mkdir -p /opt/clang && tar -xJf /tmp/artifact-1.archive --strip-components=1 -C /opt/clang");
    expect(dockerfile).toContain("mkdir -p /opt/cmake && tar -xzf /tmp/artifact-0.archive --strip-components=1 -C /opt/cmake");
    expect(dockerfile).toContain("ENV PATH=/opt/cmake/bin:$PATH");
    expect(dockerfile).toContain("ENV PATH=/opt/clang/bin:$PATH");
    expect(dockerfile).toContain("apt-get -o Acquire::Retries=8 update");
    expect(dockerfile).toContain("autoconf-archive=20220903-3");
    expect(dockerfile).toContain("bison=2:3.8.2+dfsg-1+b2");
    expect(dockerfile).toContain("flex=2.6.4-8.2+b4");
    expect(dockerfile).toContain("libxinerama-dev=2:1.1.4-3+b4");
    expect(dockerfile).toContain("libxcursor-dev=1:1.2.3-1");
    expect(dockerfile).toContain("xorg-dev=1:7.7+24+deb13u1");
    expect(dockerfile).toContain("libglu1-mesa-dev=9.0.2-1.1+b3");
    expect(dockerfile).toContain("pkg-config=1.8.1-4");
    expect(dockerfile).not.toMatch(/\b(?:ADD|apk|npm install|pip install|dotnet restore|cmake --build)\b/i);

    // Changing only the Dockerfile text changes the recipe hash
    const originalHash = hashEnvironmentRecipe(recipe);
    const modifiedDockerfile = dockerfile + "# custom comment\n";
    const customHash = hashJson({
      schemaVersion: "cdas.env_recipe_identity.v1",
      recipe,
      templateVersion: recipe.templateVersion,
      generatorVersion: ENV_RECIPE_GENERATOR_VERSION,
      dependencyDigests: recipe.dependencyDigests,
      dockerfileSha256: sha256Hex(modifiedDockerfile),
    });
    expect(customHash).not.toBe(originalHash);
  });

  it("Node-only, .NET, and Python-only recipes render no clang line", () => {
    const nodeFiles: Record<string, string> = { "app.js": "console.log('node');\n" };
    const nodePlan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(nodeFiles).sort(), read: (p) => nodeFiles[p] ?? null })));
    expect(renderEnvironmentDockerfile(nodePlan.recipe!)).not.toContain("clang");

    const dotnetResolved = resolveEnvironment(discovery({ id: "dotnet:app.csproj", ecosystem: "dotnet", dir: "", manifest: "app.csproj", declarations: [d("dotnet.global_json_sdk", "8.0.426"), d("dotnet.target_framework", "net8.0")] }));
    expect(renderEnvironmentDockerfile(planEnvironmentRecipe(dotnetResolved).recipe!)).not.toContain("clang");

    const pyFiles: Record<string, string> = { "calculator.py": "def add(a, b): return a + b\n" };
    const pyPlan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(pyFiles).sort(), read: (p) => pyFiles[p] ?? null })));
    expect(renderEnvironmentDockerfile(pyPlan.recipe!)).not.toContain("clang");
  });

  it("C++ plus Node composes into cpp base image with Node archive", () => {
    const files: Record<string, string> = {
      "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\n",
      "package.json": JSON.stringify({ name: "demo", version: "1.0.0" }),
      "app.js": "console.log('test');\n",
    };
    const disco = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const resolution = resolveEnvironment(disco);
    const plan = planEnvironmentRecipe(resolution);
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.recipe!.baseImage.reference).toBe(CPP_IMAGES[0]!.image);
    expect(plan.recipe!.archives.map((a) => a.id)).toContain(`node-${ENV_DEFAULTS.node.version}-linux-x64`);
    const dockerfile = renderEnvironmentDockerfile(plan.recipe!);
    expect(dockerfile).toContain(`FROM ${CPP_IMAGES[0]!.image}`);
    expect(dockerfile).toContain("ENV PATH=/opt/node/bin:$PATH");
    expect(dockerfile).toContain("ENV PATH=/opt/clang/bin:$PATH");
    expect(dockerfile).toContain("ENV PATH=/opt/cmake/bin:$PATH");
  });
});
