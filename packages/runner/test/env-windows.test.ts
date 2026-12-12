import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import {
  planWindowsEnvironmentRecipe,
  probeWindowsContainment,
  windowsHostBuild,
  WINDOWS_HOST_TOO_OLD_MESSAGE,
  WINDOWS_NET10_NEEDS_NEWER_MESSAGE,
  renderWindowsEnvironmentDockerfile,
} from "../src/env-windows.js";
import { PYTHON_WINDOWS_BUILDS, closestPythonWindowsBuild, pythonWindowsBuildFor, pythonWindowsMatchesLinux } from "../src/python-windows.js";
import { DockerActionUnverified } from "../src/docker-queue.js";

const SCRATCH = testTempPath(import.meta.url, "windows-env-tests");
mkdirSync(SCRATCH, { recursive: true });

describe("Stage 15e Windows Hyper-V containment probe, recipe planner, and .NET 8.0 Docker image", () => {
  it("fails closed with WINDOWS_CONTAINMENT_UNAVAILABLE when the active Docker daemon is in Linux containers mode", async () => {
    const probe = await probeWindowsContainment();
    expect(probe.schema).toBe("cdas.env_windows_containment.v1");
    expect(probe.isolation).toBe("hyperv");
    expect(probe.network).toBe("none");
    expect(probe.user).toBe("ContainerUser");
    if (probe.daemon_os !== "windows") {
      expect(probe.status).toBe("WINDOWS_CONTAINMENT_UNAVAILABLE");
      expect(probe.reasons.join(" ")).toContain("WINDOWS_CONTAINMENT_UNAVAILABLE");
    }
  });

  it("discovers a running desktop-windows context when the default Docker context is Linux", async () => {
    const fake = (args: string[], env?: NodeJS.ProcessEnv) => {
      if (args[0] === "context" && args[1] === "ls") return { stdout: "default\ndesktop-linux\ndesktop-windows\n", stderr: "" };
      if (env?.DOCKER_CONTEXT === "desktop-windows") {
        if (args.includes("{{.OSType}}")) return { stdout: "windows\n", stderr: "" };
        if (args.includes("{{.KernelVersion}}")) return { stdout: "10.0 19045 (x)\n", stderr: "" };
        return { stdout: '"hyperv"\n', stderr: "" };
      }
      if (args.includes("{{.OSType}}")) return { stdout: "linux\n", stderr: "" };
      throw new Error(`unexpected call: ${args.join(" ")}`);
    };
    const probe = await probeWindowsContainment(fake);
    expect(probe).toMatchObject({ status: "AVAILABLE", daemon_os: "windows", windows_base: "ltsc2019", docker_context: "desktop-windows" });
  });

  it("preserves a retained Docker lease failure instead of misreporting the daemon as unreachable", async () => {
    const probe = await probeWindowsContainment(async () => {
      throw new DockerActionUnverified("Docker cleanup is unverified; retained lease could not be recovered");
    });
    expect(probe.status).toBe("WINDOWS_CONTAINMENT_UNAVAILABLE");
    expect(probe.reasons.join(" ")).toContain("retained lease could not be recovered");
    expect(probe.reasons.join(" ")).not.toContain("Docker daemon is unreachable");
  });

  it("says the host Windows is too old, and does not stop the review, when its build is below 17763", async () => {
    const fake = (build: string) => (args: string[]) => ({ stdout: args.includes("{{.OSType}}") ? "windows" : args.includes("{{.KernelVersion}}") ? `10.0 ${build} (x)` : '"hyperv"', stderr: "" });
    expect(await windowsHostBuild(fake("19045"))).toBe(19045);
    const old = await probeWindowsContainment(fake("17134"));
    expect(old.status).toBe("WINDOWS_CONTAINMENT_UNAVAILABLE");
    expect(old.reasons).toContain(WINDOWS_HOST_TOO_OLD_MESSAGE);
    expect(await probeWindowsContainment(fake("22631"))).toMatchObject({ status: "AVAILABLE", windows_base: "ltsc2022" });
    expect(await probeWindowsContainment(fake("20348"))).toMatchObject({ status: "AVAILABLE", windows_base: "ltsc2022" });
  });

  it("runs the 2019 base on a Windows 10 host (build 17763 to 20347) with .NET 8 only", async () => {
    const fake = (build: string) => (args: string[]) => ({ stdout: args.includes("{{.OSType}}") ? "windows" : args.includes("{{.KernelVersion}}") ? `10.0 ${build} (x)` : '"hyperv"', stderr: "" });
    const probe = await probeWindowsContainment(fake("19045"));
    expect(probe).toMatchObject({ status: "AVAILABLE", windows_base: "ltsc2019" });
    expect(await probeWindowsContainment(fake("17763"))).toMatchObject({ status: "AVAILABLE", windows_base: "ltsc2019" });
    const proj = (tfm: string): Record<string, string> => ({ "A.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>${tfm}</TargetFramework><UseWindowsForms>true</UseWindowsForms></PropertyGroup></Project>` });
    const plan = (files: Record<string, string>) => planWindowsEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null }), (p) => files[p] ?? null), { containmentProbe: probe });
    const ok = plan(proj("net8.0-windows"));
    expect(ok.status).toBe("READY_FOR_FETCH");
    expect(ok.recipe?.platform.osversion).toBe("ltsc2019");
    expect(ok.recipe?.baseImage.reference).toBe("mcr.microsoft.com/dotnet/sdk@sha256:1702676e055e30bed17d255fac54883eb7ebc09a33706e79ba243b5a8c763e28");
    expect(ok.recipe?.ecosystems[0]?.sdkVersion).toBe("8.0.426");
    const net10 = plan(proj("net10.0-windows"));
    expect(net10.status).toBe("NEEDS_SPECIFICATION");
    expect(net10.reasons.join(" ")).toContain(WINDOWS_NET10_NEEDS_NEWER_MESSAGE);
  });

  it("helper scripts beside a Windows app do not make a Linux part, but loose scripts alone still do", () => {
    const units = (files: Record<string, string>) => resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? "" }), (p) => files[p] ?? null).units;
    const csproj = (tfm: string) => `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>${tfm}</TargetFramework>${tfm.endsWith("-windows") ? "<UseWindowsForms>true</UseWindowsForms>" : ""}</PropertyGroup></Project>`;
    const scripts = { "blip/export_blip_onnx.py": "print('export')\n", "blip/inspect_blip_onnx.py": "print('inspect')\n", "tools/build.js": "console.log(1)\n" };
    // Windows-targeted: the helper scripts add no second unit, so no Linux part and no switch question.
    expect(units({ "LitEx.csproj": csproj("net8.0-windows"), ...scripts }).map((u) => u.ecosystem)).toEqual(["dotnet"]);
    // Not Windows-targeted: a loose .py file beside a real project is tooling and makes no Python unit (env-discover); loose .js still does.
    expect(units({ "App.csproj": csproj("net8.0"), ...scripts }).map((u) => u.ecosystem).sort()).toEqual(["dotnet", "node"]);
    // Loose scripts alone: unchanged.
    expect(units({ "calculator.py": "def add(a, b):\n    return a + b\n" }).map((u) => u.id)).toEqual(["python:(inferred)"]);
  });

  it("obvious Windows-only code makes a plain net8.0 project a Windows project, and its loose scripts follow it", () => {
    const csproj = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`;
    const units = (cs: string) => {
      const files: Record<string, string> = { "App.csproj": csproj, "Program.cs": cs, "tools/export.py": "print(1)\n" };
      return resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? "" }), (p) => files[p] ?? null).units;
    };
    for (const cs of [
      "using System.Windows.Forms;\nclass P {}",
      "using System.Runtime.InteropServices;\nclass P { [DllImport(\"user32.dll\")] static extern int MessageBox(); }",
      "using Microsoft.Win32;\nclass P { void F() { Registry.CurrentUser.OpenSubKey(\"x\"); } }",
      "[assembly: System.Runtime.Versioning.SupportedOSPlatform(\"windows\")]\nclass P {}",
    ]) {
      const u = units(cs);
      expect(u.map((x) => x.id)).toEqual(["dotnet:App.csproj"]);
      expect(u[0]!.status).toBe("UNSUPPORTED_PLATFORM");
      expect(u[0]!.limitations.join(" ")).toContain("Windows is used because Program.cs:");
    }
    // The project file outranks source signals: a web project (Sdk.Web) with one Windows API call stays a normal .NET project.
    const web: Record<string, string> = { "Api.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`, "Native.cs": "class N { [DllImport(\"kernel32\")] static extern int F(); }" };
    const webUnits = resolveEnvironment(discoverEnvironment({ paths: Object.keys(web).sort(), read: (p) => web[p] ?? "" }), (p) => web[p] ?? null).units;
    expect(webUnits.map((x) => x.status)).not.toContain("UNSUPPORTED_PLATFORM");
    // A cross-platform C# project: nothing Windows-only was found, and the loose .py helper is tooling, so it makes no Python unit.
    expect(units("class P { static void Main() { System.Console.WriteLine(1); } }").map((x) => x.id).sort()).toEqual(["dotnet:App.csproj"]);
  });

  it("plans a deterministic Windows environment recipe for net8.0-windows (litex profile) and renders ContainerUser Dockerfile", () => {
    const files: Record<string, string> = {
      "global.json": JSON.stringify({ sdk: { version: "8.0.426" } }),
      "LitEx.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0-windows</TargetFramework><UseWindowsForms>true</UseWindowsForms></PropertyGroup></Project>',
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const resolution = resolveEnvironment(discovery, (p) => files[p] ?? null);
    const plan = planWindowsEnvironmentRecipe(resolution, {
      containmentProbe: {
        schema: "cdas.env_windows_containment.v1",
        status: "READY",
        daemon_os: "windows",
        isolation: "hyperv",
        network: "none",
        user: "ContainerUser",
        reasons: [],
      },
    });
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.recipe?.platform).toEqual({ os: "windows", architecture: "amd64", osversion: "ltsc2022", isolation: "hyperv" });
    expect(plan.recipe?.baseImage.reference).toBe("mcr.microsoft.com/dotnet/sdk@sha256:1c44908869d463f917c4933389de1458cf9df235b80ab5a434f58ae9329ce31b");
    const dockerfile = renderWindowsEnvironmentDockerfile(plan.recipe!);
    expect(dockerfile).toContain("FROM mcr.microsoft.com/dotnet/sdk@sha256:1c44908869d463f917c4933389de1458cf9df235b80ab5a434f58ae9329ce31b");
    expect(dockerfile).toContain("USER ContainerUser");
  });

  it("reports WINDOWS_CONTAINMENT_UNAVAILABLE in planWindowsEnvironmentRecipe when Hyper-V Windows daemon is absent", () => {
    const files: Record<string, string> = {
      "global.json": JSON.stringify({ sdk: { version: "8.0.426" } }),
      "LitEx.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0-windows</TargetFramework><UseWindowsForms>true</UseWindowsForms></PropertyGroup></Project>',
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const resolution = resolveEnvironment(discovery, (p) => files[p] ?? null);
    const plan = planWindowsEnvironmentRecipe(resolution, {
      containmentProbe: {
        schema: "cdas.env_windows_containment.v1",
        status: "WINDOWS_CONTAINMENT_UNAVAILABLE",
        daemon_os: "linux",
        isolation: "hyperv",
        network: "none",
        user: "ContainerUser",
        reasons: ["WINDOWS_CONTAINMENT_UNAVAILABLE: active Docker daemon OSType is 'linux'"],
      },
    });
    expect(plan.status).toBe("WINDOWS_CONTAINMENT_UNAVAILABLE");
    expect(plan.blockers.map((b) => b.code)).toContain("WINDOWS_CONTAINMENT_UNAVAILABLE");
  });

  describe("Python in a Windows container (task 9)", () => {
    const probe = { schema: "cdas.env_windows_containment.v1", status: "AVAILABLE", daemon_os: "windows", isolation: "hyperv", network: "none", user: "ContainerUser", reasons: [], windows_base: "ltsc2022" } as const;
    const planPython = (files: Record<string, string>) => {
      const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null }), (p) => files[p] ?? null);
      return { resolution, plan: planWindowsEnvironmentRecipe(resolution, { containmentProbe: probe }) };
    };
    const script = { "calculator.py": "def add(a, b):\n    return a + b\n" };

    it("keeps the Windows table on the same exact versions as the approved Linux set, and only 3.13 and 3.14", () => {
      expect(PYTHON_WINDOWS_BUILDS.map((b) => b.minor)).toEqual(["3.13", "3.14"]);
      expect(pythonWindowsMatchesLinux()).toBe(true);
      for (const b of PYTHON_WINDOWS_BUILDS) {
        expect(b.url).toBe(`https://www.python.org/ftp/python/${b.python}/python-${b.python}-embed-amd64.zip`);
        expect(b.digest).toMatch(/^[0-9a-f]{64}$/);
      }
      expect(pythonWindowsBuildFor("3.14.8")?.digest).toBe("a93abe456ab01bd96d7a085b3cdb6566b3063f4241360d114142fbdb07f0a310");
      expect(pythonWindowsBuildFor("3.13.16")?.digest).toBe("97dae5274cc54867065e8d5a3226e48c35017ed332a0fdb0e27d5b5821961297");
      expect(pythonWindowsBuildFor("3.12.15")).toBeUndefined();
      expect(pythonWindowsBuildFor("3.11.17")).toBeUndefined();
      expect(pythonWindowsBuildFor(null)).toBeUndefined();
    });

    it("plans a Python-only project (no pin falls back to the newest approved, 3.14.8) and unpacks the zip with no stripped folder", () => {
      const { plan } = planPython(script);
      expect(plan.status).toBe("READY_FOR_FETCH");
      expect(plan.recipe?.ecosystems).toEqual([expect.objectContaining({ name: "python", pythonVersion: "3.14.8" })]);
      expect(plan.recipe?.archives).toEqual([expect.objectContaining({ id: "python-3.14.8-windows-x64", algorithm: "sha256", destination: "C:/opt/python", stripComponents: 0 })]);
      const dockerfile = renderWindowsEnvironmentDockerfile(plan.recipe!);
      expect(dockerfile).toContain("--strip-components=0 -C 'C:/opt/python'");
      expect(dockerfile).toContain("C:\\opt\\python");
      expect(dockerfile).not.toContain("--strip-components=1 -C 'C:/opt/python'");
    });

    it("selects 3.13.16 for a 3.13 pin and gives the same recipe hash every time", () => {
      const a = planPython({ ...script, ".python-version": "3.13\n" });
      const b = planPython({ ...script, ".python-version": "3.13\n" });
      expect(a.plan.recipe?.ecosystems[0]).toMatchObject({ name: "python", pythonVersion: "3.13.16" });
      expect(a.plan.recipe_hash).toBe(b.plan.recipe_hash);
      expect(a.plan.recipe_hash).not.toBe(planPython(script).plan.recipe_hash);
    });

    it("uses the closest available Windows runtime when the selected Linux version has no exact Windows build", () => {
      for (const pin of ["3.12", "3.11"]) {
        const { plan } = planPython({ ...script, ".python-version": `${pin}\n` });
        expect(plan.status, JSON.stringify({ pin, reasons: plan.reasons, blockers: plan.blockers })).toBe("READY_FOR_FETCH");
        expect(plan.recipe?.ecosystems[0]).toMatchObject({ name: "python", pythonVersion: "3.13.16" });
        expect(plan.reasons.join(" ")).toContain("closest available Windows runtime 3.13.16");
      }
      expect(closestPythonWindowsBuild("3.13.16")).toMatchObject({ build: { python: "3.13.16" }, substituted: false });
      expect(closestPythonWindowsBuild("3.12.15")).toMatchObject({ build: { python: "3.13.16" }, substituted: true });
    });

    it("says plainly that declared Python packages cannot be installed yet instead of running without them", () => {
      const { plan } = planPython({ ...script, "requirements.txt": "requests==2.32.0\n" });
      expect(plan.status).toBe("NEEDS_SPECIFICATION");
      expect(plan.reasons.join(" ")).toContain("PYTHON_DEPENDENCY_INSTALL_UNSUPPORTED");
    });

    it("leaves Node-only and .NET recipes byte-identical (no new fields on their entries)", () => {
      const { plan } = planPython({ "package.json": JSON.stringify({ name: "x", version: "1.0.0", scripts: { build: "tsc" } }), "package-lock.json": "{}" });
      for (const e of plan.recipe?.ecosystems ?? []) expect("pythonVersion" in e).toBe(false);
      for (const a of plan.recipe?.archives ?? []) expect("stripComponents" in a).toBe(false);
    });
  });

});
