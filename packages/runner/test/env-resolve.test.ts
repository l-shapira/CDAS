import { describe, expect, it } from "vitest";
import { discoverEnvironment, ENV_DISCOVERY_SCHEMA, type EnvDeclaration, type EnvDiscovery, type EnvUnit } from "../src/env-discover.js";
import { dotnetSdkSupportsTarget, resolveEnvironment, sdkCandidateForGlobalJson } from "../src/env-resolve.js";
import { planEnvironmentRecipe } from "../src/env-recipe.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";
import { NODE_IMAGES } from "../src/node-images.js";
import { APPROVED_IMAGES } from "../src/policy.js";

const declaration = (kind: EnvDeclaration["kind"], value: string, path = "package.json"): EnvDeclaration =>
  ({ kind, path, line: 1, value, conditional: false, unresolved: null, sha256: "a".repeat(64) });
const unit = (...declarations: EnvDeclaration[]): EnvUnit => ({ id: "node:package.json", ecosystem: "node", dir: "", manifest: "package.json", declarations });
const discovery = (u: EnvUnit): EnvDiscovery => ({ schema: ENV_DISCOVERY_SCHEMA, units: [u], repo_declarations: [], unsupported_build_files: [], uncovered_sources: [], problems: [] });

describe("Stage 15 environment resolution", () => {
  it("uses the default only when it satisfies constraints and plans declared scripts", () => {
    const result = resolveEnvironment(discovery(unit(declaration("node.engines", ">=20"), declaration("node.dependencies", "2"), declaration("node.script", "build=tsc"), declaration("node.script", "test=vitest"))));
    expect(result.units[0]?.components[0]).toMatchObject({ status: "RESOLVED", version: ENV_DEFAULTS.node.version, decided_by: "constraint" });
    expect(result.units[0]?.dependencies.status).toBe("DEDE_INTEGRITY_REQUIRED");
    expect(result.units[0]?.commands).toEqual({ build: ["npm run build"], test: ["npm test"] });
  });

  it("does not guess when explicit pins conflict, and warns but still resolves when no approved Node satisfies the constraint", () => {
    const conflict = resolveEnvironment(discovery(unit(declaration("node.version_file", "20"), declaration("node.volta", "22"))));
    expect(conflict.units[0]?.components[0]).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
    const incompatible = resolveEnvironment(discovery(unit(declaration("node.engines", `>=${Number(ENV_DEFAULTS.node.version.split(".")[0]) + 2}`))));
    const component = incompatible.units[0]?.components[0];
    expect(component).toMatchObject({ status: "RESOLVED", version: ENV_DEFAULTS.node.version });
    expect(component?.reasons.join(" ")).toContain(`which the approved version ${ENV_DEFAULTS.node.version} does not satisfy; results may differ from the intended runtime.`);
  });

  it("selects the latest approved pinned Python version when absent (noting version_not_specified) and never inserts a C++ standard default", () => {
    const py = resolveEnvironment(discovery({ ...unit(), id: "python:pyproject.toml", ecosystem: "python", manifest: "pyproject.toml", declarations: [declaration("python.manifest", "pyproject.toml")] }));
    expect(py.units[0]?.components[0]).toMatchObject({ status: "RESOLVED", version: "3.14.8", decided_by: "default" });
    expect(py.units[0]?.components[0]?.reasons.join(" ")).toContain("version_not_specified");
    const cmake = resolveEnvironment(discovery({ ...unit(), id: "cmake:CMakeLists.txt", ecosystem: "cmake", manifest: "CMakeLists.txt", declarations: [declaration("cmake.language", "CXX", "CMakeLists.txt")] }));
    expect(cmake.units[0]?.components.find((x) => x.name === "cxx-standard")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
    expect(cmake.units[0]?.dependencies.status).toBe("EVIDENCE_AVAILABLE");
    const native = resolveEnvironment(discovery({ ...unit(), id: "cmake:CMakeLists.txt", ecosystem: "cmake", manifest: "CMakeLists.txt",
      declarations: [declaration("cmake.find_package", "OpenSSL", "CMakeLists.txt")] }));
    expect(native.units[0]?.components.find(component => component.name === "gcc")?.status).toBe("RESOLVED");
    expect(native.units[0]?.dependencies).toEqual({ lockfiles: [], status: "DEDE_INTEGRITY_REQUIRED" });
  });

  it("uses the bound Python reader and derives the approved CPython ABI for an in-image probe", () => {
    const py = { ...unit(), id: "python:pyproject.toml", ecosystem: "python" as const, dir: "python", manifest: "python/pyproject.toml", declarations: [declaration("python.manifest", "pyproject.toml", "python/pyproject.toml")] };
    const discoveryResult = discovery(py);
    const files: Record<string, string> = { "python/.python-version": "3.12\n", "python/pyproject.toml": '[project]\nrequires-python = ">=3.11,<3.13"\n' };
    const resolved = resolveEnvironment(discoveryResult, (path) => files[path] ?? null).units[0]!;
    expect(resolved.components.find((x) => x.name === "python")).toMatchObject({ status: "RESOLVED", version: "3.12.15", decided_by: "pin" });
    expect(resolved.components.find((x) => x.name === "python-implementation")).toMatchObject({ status: "RESOLVED", version: "CPython" });
    expect(resolved.components.find((x) => x.name === "python-abi")).toMatchObject({ status: "RESOLVED", version: "cp312", decided_by: "pin" });
    const conflict = resolveEnvironment(discoveryResult, (path) => path.endsWith(".python-version") ? "3.13\n" : '[project]\nrequires-python = "<3.13"\n').units[0]!;
    expect(conflict.components.find((x) => x.name === "python")).toMatchObject({ status: "RESOLVED", version: "3.13.16" });
    expect(conflict.components.find((x) => x.name === "python")?.reasons.join(" ")).toMatch(/requires-python/);
  });

  it("resolves only the package manager provisioned by the approved Node image", () => {
    const valid = resolveEnvironment(discovery(unit(declaration("node.package_manager", ENV_DEFAULTS.node.package_manager))));
    expect(valid.units[0]?.components.find((x) => x.name === "package-manager")).toMatchObject({ status: "RESOLVED", version: ENV_DEFAULTS.node.package_manager, decided_by: "pin" });
    const unsupported = resolveEnvironment(discovery(unit(declaration("node.package_manager", "pnpm@9.15.4"))));
    expect(unsupported.units[0]?.components.find((x) => x.name === "package-manager")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
    const mutable = resolveEnvironment(discovery(unit(declaration("node.package_manager", "pnpm@latest"))));
    expect(mutable.units[0]?.components.find((x) => x.name === "package-manager")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
  });

  it("defaults net8.0 projects to SDK 10 while preserving the target and honors global.json roll-forward", () => {
    const project = { ...unit(), id: "dotnet:app.csproj", ecosystem: "dotnet" as const, manifest: "app.csproj", declarations: [declaration("dotnet.target_framework", "net8.0", "app.csproj")] };
    const latest = resolveEnvironment(discovery(project)).units[0]!;
    expect(latest.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ status: "RESOLVED", version: "10.0.402", decided_by: "default" });
    expect(latest.components.find((x) => x.name === "dotnet-sdk")?.declarations).toContainEqual(expect.objectContaining({ kind: "dotnet.target_framework", value: "net8.0" }));
    const rolled = resolveEnvironment(discovery({ ...project, declarations: [declaration("dotnet.target_framework", "net8.0", "app.csproj"), declaration("dotnet.global_json_sdk", "8.0.100;rollForward=latestMajor", "global.json")] })).units[0]!;
    expect(rolled.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ status: "RESOLVED", version: "10.0.402", decided_by: "pin" });
    const pinned = resolveEnvironment(discovery({ ...project, declarations: [declaration("dotnet.target_framework", "net8.0", "app.csproj"), declaration("dotnet.global_json_sdk", "8.0.426", "global.json")] })).units[0]!;
    expect(pinned.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ status: "RESOLVED", version: "8.0.426", decided_by: "pin" });
    const prerelease = resolveEnvironment(discovery({ ...project, declarations: [declaration("dotnet.target_framework", "net8.0", "app.csproj"), declaration("dotnet.global_json_sdk", "10.0.100;allowPrerelease=true", "global.json")] })).units[0]!;
    expect(prerelease.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
    const stableAllowPrerelease = resolveEnvironment(discovery({ ...project, declarations: [declaration("dotnet.target_framework", "net8.0", "app.csproj"), declaration("dotnet.global_json_sdk", "10.0.402;allowPrerelease=true", "global.json")] })).units[0]!;
    expect(stableAllowPrerelease.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ status: "RESOLVED", version: "10.0.402", decided_by: "pin" });
    const disabled = resolveEnvironment(discovery({ ...project, declarations: [declaration("dotnet.target_framework", "net8.0", "app.csproj"), declaration("dotnet.global_json_sdk", "8.0.100;rollForward=disable", "global.json")] })).units[0]!;
    expect(disabled.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
    const incompatible = resolveEnvironment(discovery({ ...project, declarations: [declaration("dotnet.target_framework", "net10.0", "app.csproj"), declaration("dotnet.global_json_sdk", "8.0.426", "global.json")] })).units[0]!;
    expect(incompatible.components.find((x) => x.name === "dotnet-sdk")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
    expect(latest.components.find((x) => x.name === "dotnet-sdk")?.reasons.join(" ")).toContain("versioning-sdk-msbuild-vs");
  });

  it("follows global.json feature-band matching and only claims documented SDK-to-TFM support", () => {
    const approved = ["8.0.101", "8.0.199", "8.0.201", "8.0.202", "8.1.101", "8.1.201", "9.0.201", "10.0.100", "10.0.402"].map((sdk) => ({ sdk }));
    expect(sdkCandidateForGlobalJson("8.0.100;rollForward=patch", approved).version).toBe("8.0.199");
    expect(sdkCandidateForGlobalJson("8.0.100;rollForward=feature", approved).version).toBe("8.0.199");
    expect(sdkCandidateForGlobalJson("8.0.100;rollForward=latestFeature", approved).version).toBe("8.0.202");
    expect(sdkCandidateForGlobalJson("8.0.100;rollForward=minor", approved).version).toBe("8.0.199");
    expect(sdkCandidateForGlobalJson("8.0.100;rollForward=latestMinor", approved).version).toBe("8.1.201");
    expect(sdkCandidateForGlobalJson("8.0.100;rollForward=major", approved).version).toBe("8.0.199");
    expect(sdkCandidateForGlobalJson("8.0.100;rollForward=latestMajor", approved).version).toBe("10.0.402");
    expect(dotnetSdkSupportsTarget("10.0.402", "net8.0")).toBe(true);
    expect(dotnetSdkSupportsTarget("8.0.426", "net10.0")).toBe(false);
    expect(dotnetSdkSupportsTarget("10.0.402", "net11.0")).toBe(false);
    expect(dotnetSdkSupportsTarget("10.0.402", "netcoreapp3.1")).toBe(false);
  });

  it("preserves unsupported or malformed global.json SDK selection as unresolved evidence", () => {
    for (const config of [
      '{"sdk":{"version":"10.0.100","paths":[".dotnet"]}}',
      '{"sdk":{"version":10}}',
      '{"sdk":{"version":"10.0.100","rollForward":4}}',
      '{"sdk":{"version":"10.0.100","allowPrerelease":"false"}}',
      '{"sdk":{"version":"10.0.100"',
    ]) {
      const files = { "app.csproj": "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>", "global.json": config };
      const discovered = discoverEnvironment({ paths: Object.keys(files).sort(), read: (path) => files[path as keyof typeof files] ?? null });
      const resolved = resolveEnvironment(discovered, (path) => files[path as keyof typeof files] ?? null).units[0]!;
      expect(resolved.components.find((component) => component.name === "dotnet-sdk")).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null });
      expect(resolved.components.find((component) => component.name === "dotnet-sdk")?.reasons.length).toBeGreaterThan(0);
    }
  });

  describe("Stage 10.7 Node and npm resolution rules", () => {
    // Case 1: Exact pin equals an approved version -> use it, no notice, READY_FOR_FETCH
    it("Case 1: pin equal to approved 24.22.1 yields resolved version, no notice, and READY_FOR_FETCH", () => {
      const v24 = NODE_IMAGES[1]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", v24))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v24, decided_by: "pin", reasons: [] });
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    it("Case 1: pin equal to approved 26.12.1 yields resolved version, no notice, and READY_FOR_FETCH", () => {
      const v26 = NODE_IMAGES[0]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", v26))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v26, decided_by: "pin", reasons: [] });
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    // Case 2: Named exact version older than newest approved -> nearest approved >= pin
    // Example 1: 22.23.3 -> 24.22.1 (different major line)
    it("Case 2: pin 22.23.3 maps to 24.22.1 with different-major notice, RESOLVED, and READY_FOR_FETCH", () => {
      const v24 = NODE_IMAGES[1]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", "22.23.3"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v24, decided_by: "pin" });
      expect(nodeComp?.reasons).toEqual([
        `Node.js 22.23.3 was requested, but it is no longer supported or is nearing end of support; CDAS used the newer approved Node.js ${v24} instead.`,
      ]);
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    // Example 2: 24.5.0 -> 24.22.1 (same major line)
    it("Case 2: pin 24.5.0 maps to 24.22.1 with same-line patch notice, RESOLVED, and READY_FOR_FETCH", () => {
      const v24 = NODE_IMAGES[1]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", "24.5.0"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v24, decided_by: "pin" });
      expect(nodeComp?.reasons).toEqual([
        `Node.js 24.5.0 was requested; CDAS used the newer approved patch release ${v24} of the same line.`,
      ]);
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    // Example 3: 25.9.0 -> 26.12.1 (different major line)
    it("Case 2: pin 25.9.0 maps to 26.12.1 with different-major notice, RESOLVED, and READY_FOR_FETCH", () => {
      const v26 = NODE_IMAGES[0]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", "25.9.0"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v26, decided_by: "pin" });
      expect(nodeComp?.reasons).toEqual([
        `Node.js 25.9.0 was requested, but it is no longer supported or is nearing end of support; CDAS used the newer approved Node.js ${v26} instead.`,
      ]);
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    // Example 4: 26.0.0 -> 26.12.1 (same major line)
    it("Case 2: pin 26.0.0 maps to 26.12.1 with same-line patch notice, RESOLVED, and READY_FOR_FETCH", () => {
      const v26 = NODE_IMAGES[0]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", "26.0.0"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v26, decided_by: "pin" });
      expect(nodeComp?.reasons).toEqual([
        `Node.js 26.0.0 was requested; CDAS used the newer approved patch release ${v26} of the same line.`,
      ]);
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    // Case 3: Named exact version newer than every approved version
    it("Case 3: pin 27.0.0 newer than every approved version yields NEEDS_SPECIFICATION", () => {
      const v26 = NODE_IMAGES[0]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", "27.0.0"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "NEEDS_SPECIFICATION", version: null, decided_by: null });
      expect(nodeComp?.reasons).toEqual([
        `Node.js 27.0.0 is newer than the newest approved image (${v26}); an approved image for it has not been added yet`,
      ]);
    });

    // Case 4: No pin -> engines constraints
    it("Case 4: no pin, engines '<25' selects newest approved version satisfying constraints (24.22.1)", () => {
      const v24 = NODE_IMAGES[1]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.engines", "<25"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v24, decided_by: "constraint", reasons: [] });
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    it("Case 4: no pin, engines '>=28' satisfying none uses default (26.12.1) with warning sentence", () => {
      const v26 = NODE_IMAGES[0]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.engines", ">=28"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v26, decided_by: "constraint" });
      expect(nodeComp?.reasons).toEqual([
        `The project declares engines ">=28", which the approved version ${v26} does not satisfy; results may differ from the intended runtime.`,
      ]);
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    it("Case 4: no pin, no engines constraints uses default (26.12.1), reasons empty", () => {
      const v26 = NODE_IMAGES[0]!.version;
      const res = resolveEnvironment(discovery(unit()));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v26, decided_by: "default", reasons: [] });
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    // Case 5: Mapped pin failing engines -> keep existing second warning sentence
    it("Case 5: pin 20.1.0 with engines '<21' resolves to 24.22.1 with mapping notice and warning sentence", () => {
      const v24 = NODE_IMAGES[1]!.version;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", "20.1.0"), declaration("node.engines", "<21"))));
      const nodeComp = res.units[0]?.components.find((c) => c.name === "node");
      expect(nodeComp).toMatchObject({ status: "RESOLVED", version: v24, decided_by: "pin" });
      expect(nodeComp?.reasons).toEqual([
        `Node.js 20.1.0 was requested, but it is no longer supported or is nearing end of support; CDAS used the newer approved Node.js ${v24} instead.`,
        `The project declares engines "<21", which the approved version ${v24} does not satisfy; results may differ from the intended runtime.`,
      ]);
      const plan = planEnvironmentRecipe(res);
      expect(plan.status).toBe("READY_FOR_FETCH");
    });

    // Node base image and archive selection test
    it("pin of 24.22.1 yields base image and archive of 24.22.1, and no-pin yields 26.12.1", () => {
      const v24 = NODE_IMAGES[1]!.version;
      const res24 = resolveEnvironment(discovery(unit(declaration("node.version_file", v24))));
      const plan24 = planEnvironmentRecipe(res24);
      expect(plan24.status).toBe("READY_FOR_FETCH");
      expect(plan24.recipe?.baseImage.reference).toBe(NODE_IMAGES[1]!.image);

      const resNoPin = resolveEnvironment(discovery(unit()));
      const planNoPin = planEnvironmentRecipe(resNoPin);
      expect(planNoPin.status).toBe("READY_FOR_FETCH");
      expect(planNoPin.recipe?.baseImage.reference).toBe(NODE_IMAGES[0]!.image);
    });

    // Policy tests (Step 5d)
    it("policy tests: APPROVED_IMAGES[0] and [1] are unchanged and Node 26 image is present", () => {
      expect(APPROVED_IMAGES[0]).toBe("node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a");
      expect(APPROVED_IMAGES[1]).toBe("cdas-scanners@sha256:6fd7cb1a9aa71cd1b3c67debf351b7967fcf4770d20a0986ee87c9f6901ee59f");
      expect(APPROVED_IMAGES).toContain(NODE_IMAGES[0]!.image);
    });

    // npm resolution tests
    it("older npm pin maps to the selected Node image's npm version with notice", () => {
      const v26 = NODE_IMAGES[0]!;
      const res = resolveEnvironment(discovery(unit(declaration("node.version_file", v26.version), declaration("node.package_manager", "npm@10.9.9"))));
      const pmComp = res.units[0]?.components.find((c) => c.name === "package-manager");
      const approvedNpm = v26.package_manager.replace(/^npm@/, "");
      expect(pmComp).toMatchObject({
        status: "RESOLVED",
        version: v26.package_manager,
        decided_by: "pin",
      });
      expect(pmComp?.reasons).toContain(
        `npm 10.9.9 was requested, but it is no longer supported or is nearing end of support; CDAS used the newer approved npm ${approvedNpm} instead.`,
      );
    });
  });
});
