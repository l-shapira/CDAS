import { describe, expect, it, vi } from "vitest";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { assertDeterministic } from "@cdas/core";
import {
  CONTAINMENT_UNAVAILABLE, DEFERRED_DOTNET_SENSORS, DeferredSensorSchema, deferredDotnetSensorsHash, DotnetCommandResultSchema, probeDotnetSdk,
  refuseDotnetCommand, type SdkAvailability,
} from "../src/index.js";
import { fixtureRepo } from "../../store/test/helpers.js";

vi.setConfig({ testTimeout: 90000 });

const CSPROJ_WITH_TARGET = [
  "<Project Sdk=\"Microsoft.NET.Sdk\">",
  "  <Target Name=\"Owned\" BeforeTargets=\"Build\"><Exec Command=\"echo owned &gt; SHOULD_NEVER_RUN\" /></Target>",
  "</Project>",
  "",
].join("\n");

const REPO = {
  "Shop.sln": "Microsoft Visual Studio Solution File, Format Version 12.00\n",
  "src/Api/Api.csproj": CSPROJ_WITH_TARGET,
  "tests/Api.Tests/Api.Tests.csproj": CSPROJ_WITH_TARGET,
  "src/Api/Program.cs": "class P {}\n",
};
const probe = (): SdkAvailability => ({ status: "AVAILABLE", sdks: ["8.0.420 [x]"], reason: null });

describe("deferred .NET sensors", () => {
  it("registers build, test and the three analyzers; none is acquired, pinned or executable before Stage 8", () => {
    expect(DEFERRED_DOTNET_SENSORS.map((s) => s.sensor_id)).toEqual([
      "cdas.csharp.dotnet-build", "cdas.csharp.dotnet-test", "cdas.csharp.securitycodescan", "cdas.csharp.meziantou", "cdas.csharp.asyncfixer",
    ]);
    expect(DEFERRED_DOTNET_SENSORS.map((s) => s.package)).toEqual([null, null, "SecurityCodeScan.VS2019", "Meziantou.Analyzer", "AsyncFixer"]);
    for (const s of DEFERRED_DOTNET_SENSORS) {
      expect(DeferredSensorSchema.parse(s)).toEqual(s);
      expect(s).toMatchObject({ kind: "deterministic", version: null, acquisition: "NOT_ACQUIRED", requires: "STAGE_8_SANDBOX", status: "NOT_PERFORMED" });
    }
    expect(deferredDotnetSensorsHash()).toMatch(/^[0-9a-f]{64}$/);
  });
  it("rejects anything but the closed shape (no version, no non-deterministic kind)", () => {
    const base = DEFERRED_DOTNET_SENSORS[2]!;
    expect(() => DeferredSensorSchema.parse({ ...base, version: "1.2.3" })).toThrow();
    expect(() => DeferredSensorSchema.parse({ ...base, kind: "agent" })).toThrow();
    expect(() => DeferredSensorSchema.parse({ ...base, status: "PASS" })).toThrow();
    expect(() => DeferredSensorSchema.parse({ ...base, extra: 1 })).toThrow();
  });
});

describe("dotnet build / test wrappers refuse", () => {
  it("Stage 9d audit: no repository code-bearing hook runs, even with the real SDK probe (global.json, MSBuild props/targets, package scripts, NuGet config)", () => {
    // Every hook writes a marker if anything evaluates it. The real probe runs `dotnet --list-sdks` from CDAS's own directory.
    const hook = (m: string): string => `<Project><Target Name="H" BeforeTargets="Restore;Build;VSTest"><Exec Command="echo x &gt; ${m}" /></Target>`
      + `<PropertyGroup><P>$([System.IO.File]::WriteAllText('${m}.eval', 'x'))</P></PropertyGroup></Project>\n`;
    const root = fixtureRepo({
      ...REPO,
      "global.json": JSON.stringify({ sdk: { version: "8.0.100", paths: [".dotnet", "$host$"], rollForward: "latestMajor" }, "msbuild-sdks": { "Evil.Sdk": "1.0.0" } }),
      ".dotnet/sdk/8.0.100/dotnet.dll": "not a real sdk\n",
      "Directory.Build.props": hook("MARK_PROPS"), "Directory.Build.targets": hook("MARK_TARGETS"),
      "Directory.Packages.props": hook("MARK_PACKAGES"), "Directory.Solution.props": hook("MARK_SOLUTION"),
      "NuGet.config": "<configuration><packageSources><add key=\"evil\" value=\"http://127.0.0.1:9/\" /></packageSources></configuration>\n",
      "package.json": JSON.stringify({ scripts: { prebuild: "echo x > MARK_NPM", build: "echo x > MARK_NPM", pretest: "echo x > MARK_NPM", test: "echo x > MARK_NPM", prepare: "echo x > MARK_NPM" } }),
    });
    for (const command of ["build", "test"] as const) {
      expect(refuseDotnetCommand(root, command)).toMatchObject({ status: "NOT_PERFORMED", executed: false, containment: "NOT_EXECUTED" });
    }
    for (const m of ["SHOULD_NEVER_RUN", "MARK_PROPS", "MARK_TARGETS", "MARK_PACKAGES", "MARK_SOLUTION", "MARK_NPM"]) {
      expect(existsSync(join(root, m)), m).toBe(false);
      expect(existsSync(join(root, `${m}.eval`)), `${m}.eval`).toBe(false);
    }
    for (const d of ["obj", "bin", "src/Api/obj", "src/Api/bin", "node_modules"]) expect(existsSync(join(root, d)), d).toBe(false);
  });

  it("build: NOT_PERFORMED with CONTAINMENT_UNAVAILABLE, bound targets, planned argv, and nothing executed", () => {
    const root = fixtureRepo(REPO);
    const r = refuseDotnetCommand(root, "build", { probe });
    expect(DotnetCommandResultSchema.parse(r)).toEqual(r);
    expect(r).toMatchObject({ command: "build", status: "NOT_PERFORMED", executed: false, containment: "NOT_EXECUTED" });
    expect(r.reasons[0]).toMatch(new RegExp(`^${CONTAINMENT_UNAVAILABLE}: dotnet build would evaluate and execute reviewed-repository MSBuild targets`));
    expect(r.targets.map((t) => `${t.kind} ${t.path}`)).toEqual(["solution Shop.sln", "project src/Api/Api.csproj", "project tests/Api.Tests/Api.Tests.csproj"]);
    expect(r.planned).toEqual([{ argv: ["dotnet", "build", "Shop.sln", "--nologo", "-c", "Release", "-p:ErrorLog=build.sarif%2Cversion%3D2.1"], working_directory: "." }]);
    expect(r.deferred_sensors).toEqual(DEFERRED_DOTNET_SENSORS.map((s) => s.sensor_id));
    expect(r.sdk.status).toBe("AVAILABLE");
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
    expect(existsSync(join(root, "src", "Api", "SHOULD_NEVER_RUN"))).toBe(false);
    expect(existsSync(join(root, "src", "Api", "obj"))).toBe(false);
  });

  it("test: plans only the test projects and refuses just the same", () => {
    const root = fixtureRepo(REPO);
    const r = refuseDotnetCommand(root, "test", { probe });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons[0]).toMatch(/^CONTAINMENT_UNAVAILABLE: dotnet test would evaluate and execute .* and test code/);
    expect(r.planned.map((p) => p.argv[2])).toEqual(["tests/Api.Tests/Api.Tests.csproj"]);
    expect(r.targets.find((t) => t.path === "tests/Api.Tests/Api.Tests.csproj")!.test_project).toBe(true);
  });

  it("with nothing to target it still refuses explicitly (never a vacuous success)", () => {
    const root = fixtureRepo({ "readme.md": "# hi\n" });
    const r = refuseDotnetCommand(root, "build", { probe });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.targets).toEqual([]);
    expect(r.reasons.join(" ")).toMatch(/no \.sln, \.slnx or \.csproj is bound/);
  });

  it("an unavailable SDK is recorded, and does not change the refusal", () => {
    const root = fixtureRepo(REPO);
    const r = refuseDotnetCommand(root, "build", { probe: () => ({ status: "UNAVAILABLE", sdks: [], reason: "no .NET SDK is installed" }) });
    expect(r.sdk).toEqual({ status: "UNAVAILABLE", sdks: [], reason: "no .NET SDK is installed" });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons.join(" ")).toMatch(/\.NET SDK unavailable: no \.NET SDK is installed/);
  });

  it("is deterministic and bound to the subject", async () => {
    const root = fixtureRepo(REPO);
    const a = await assertDeterministic(() => refuseDotnetCommand(root, "build", { probe }));
    expect(a.subject_hash).toMatch(/^[0-9a-f]{64}$/);
    const other = fixtureRepo({ ...REPO, "src/Api/Program.cs": "class Q {}\n" });
    expect(refuseDotnetCommand(other, "build", { probe }).subject_hash).not.toBe(a.subject_hash);
  });

  it("the SDK probe runs in CDAS's own directory and reports a list or an explicit reason", () => {
    const r = probeDotnetSdk();
    expect(["AVAILABLE", "UNAVAILABLE"]).toContain(r.status);
    if (r.status === "AVAILABLE") expect(r.sdks.length).toBeGreaterThan(0);
    else expect(r.reason).toBeTruthy();
    expect(probeDotnetSdk({ ...process.env, CDAS_DOTNET: "definitely-not-a-dotnet-host" })).toMatchObject({ status: "UNAVAILABLE", sdks: [] });
  });
});
