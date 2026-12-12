import { testTempPath } from "../../store/test/helpers.js";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { WindowsContainmentProbeResult } from "@cdas/runner";
import { environmentExecutionTool as runEnvironmentExecutionTool } from "../src/environment-execution.js";
import { linuxSwitchQuestion, mixedPlatformQuestion, windowsSwitchQuestion, type WindowsHooks } from "../src/environment-windows.js";
import { windowsFixtureRun } from "./windows-fixture-run.js";
import { withReviewExport } from "./dede-test-context.js";

const TMP = testTempPath(import.meta.url, "win-part-tests");
const project = (extra: Record<string, string> = {}) => {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "p-"));
  writeFileSync(join(dir, "App.csproj"), '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>WinExe</OutputType><TargetFramework>net8.0-windows</TargetFramework><UseWPF>true</UseWPF></PropertyGroup></Project>');
  writeFileSync(join(dir, "Program.cs"), "namespace App { public static class P { public static int Main() { return 0; } } }");
  for (const [k, v] of Object.entries(extra)) writeFileSync(join(dir, k), v);
  return dir;
};
const probe = (over: Partial<WindowsContainmentProbeResult>): WindowsContainmentProbeResult => ({ schema: "cdas.env_windows_containment.v1", status: "AVAILABLE", daemon_os: "windows", isolation: "hyperv", network: "none", user: "ContainerUser", reasons: [], ...over });
const calls = { built: 0, ran: [] as string[][] };
const hooks = (p: WindowsContainmentProbeResult, image: string | null = null): Partial<WindowsHooks> => ({
  probe: () => p,
  findImage: async () => image,
  build: async (r, h) => { calls.built += 1; return { schema: "cdas.env_windows_build_result.v1", status: "IMAGE_VALIDATED", recipe_hash: h, image_tag: `cdas-env:${h}`, image_digest: "sha256:" + "b".repeat(64), platform: "windows/amd64", isolation: "hyperv", base_image: r.baseImage.reference, probes: [], failure_code: null, failure_detail: null }; },
  run: async (spec) => { calls.ran.push([...spec.argv]); return windowsFixtureRun(spec); },
});
const body = async (action: "build" | "test", args: Parameters<typeof runEnvironmentExecutionTool>[1]) => JSON.parse((await withReviewExport(args.root, () => runEnvironmentExecutionTool(action, args))).text);

describe("Windows part of a review", () => {
  it("Docker in Linux mode: a Windows-only project is not run, the plain message asks for the switch, nothing is switched", async () => {
    calls.built = 0; calls.ran = [];
    const r = await body("build", { root: project(), windowsHooks: hooks(probe({ status: "WINDOWS_CONTAINMENT_UNAVAILABLE", daemon_os: "linux", reasons: ["x", "This needs Windows containers. Docker is in Linux mode. Right-click the Docker icon and choose Switch to Windows containers."] })) });
    expect(r.status).toBe("NOT_APPLICABLE");
    expect(r.reasons.join(" ")).toContain("Switch to Windows containers");
    expect(r.dependency_notes.join(" ")).toContain("Docker is in Linux mode");
    expect(calls.built).toBe(0);
    expect(calls.ran).toEqual([]);
  });

  it("host too old: plain note, review continues", async () => {
    const r = await body("build", { root: project(), windowsHooks: hooks(probe({ status: "WINDOWS_CONTAINMENT_UNAVAILABLE", reasons: ["old", "This needs a newer Windows. The Windows container images CDAS uses need Windows 10 version 1809 or newer (Windows 11 and Windows Server 2022 also work), and this computer is older. Your review continues from source meanwhile."] })) });
    expect(r.status).toBe("NOT_APPLICABLE");
    expect(r.reasons.join(" ")).toContain("Windows 10 version 1809 or newer");
  });

  it("Windows mode, image missing: asks before downloading, then asks before running, then runs with --network=none rules", async () => {
    calls.built = 0; calls.ran = [];
    const root = project();
    const h = hooks(probe({}));
    const ask = await body("build", { root, windowsHooks: h });
    expect(ask.status).toBe("AWAITING_APPROVAL");
    expect(ask.reasons.join(" ")).toContain("download");
    expect(calls.built).toBe(0);
    const runAsk = await body("build", { root, approveDownload: true, windowsHooks: h });
    expect(runAsk.status).toBe("AWAITING_APPROVAL");
    expect(runAsk.reasons.join(" ")).toContain("--network=none");
    expect(calls.built).toBe(1);
    expect(calls.ran).toEqual([]);
    const done = await body("build", { root, approveDownload: true, authorize: true, windowsHooks: h });
    expect(done.status, JSON.stringify(done)).toBe("EXECUTED");
    expect(done.commands.length).toBeGreaterThan(0);
    expect(calls.ran[0]![0]).toBe("dotnet");
    expect(calls.ran.some(argv => argv.includes("build"))).toBe(true);
  });

  it("downloads=never: the Windows part is skipped with a plain note", async () => {
    const r = await body("build", { root: project(), downloads: "never", windowsHooks: hooks(probe({})) });
    expect(r.status).toBe("NOT_APPLICABLE");
    expect(r.reasons.join(" ")).toContain("downloads setting is never");
  });

  it("image already present: no download question, runs once approved; a failing command is reported, not hidden", async () => {
    calls.ran = [];
    const h = hooks(probe({}), "sha256:" + "c".repeat(64));
    h.run = async spec => spec.argv.includes("--version") ? windowsFixtureRun(spec) : ({ ...windowsFixtureRun(spec), exit_code: 1, stderr: "boom" });
    const r = await body("build", { root: project(), authorize: true, windowsHooks: h });
    expect(r.status).toBe("EXECUTION_FAILED");
    expect(r.commands[0].stderr).toBe("boom");
    expect(r.commands).toHaveLength(1);
  });

  it("locked NuGet packages: asks first, fetches on the host, stages the feed, and restores from it before the build", async () => {
    const hash = createHash("sha512").update("pkg").digest("base64");
    const csproj = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>WinExe</OutputType><TargetFramework>net8.0-windows</TargetFramework><UseWPF>true</UseWPF></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.4" /></ItemGroup></Project>';
    const lock = JSON.stringify({ version: 1, dependencies: { "net8.0-windows": { "Newtonsoft.Json": { type: "Direct", requested: "[13.0.4, )", resolved: "13.0.4", contentHash: hash } } } });
    const root = project({ "App.csproj": csproj, "packages.lock.json": lock });
    const seen = { fetched: [] as string[], staged: 0, ran: [] as string[][], revocation: [] as string[] };
    const h = hooks(probe({}), "sha256:" + "c".repeat(64));
    h.fetchNuget = async (pkgs) => { seen.fetched = pkgs.map((p) => `${p.name}@${p.version}`); return { status: "FETCHED", fetched: pkgs.length, reused: 0, reasons: [] }; };
    h.stageNuget = (_w, _c, pkgs) => { seen.staged = pkgs.length; return pkgs.length; };
    h.run = async (spec) => { seen.ran.push([...spec.argv]); seen.revocation.push(spec.env.NUGET_CERT_REVOCATION_MODE ?? "missing"); return windowsFixtureRun(spec); };

    const ask = await body("build", { root, authorize: true, windowsHooks: h });
    expect(ask.status).toBe("AWAITING_APPROVAL");
    expect(ask.reasons.join(" ")).toContain("NuGet package");
    expect(seen.fetched).toEqual([]);

    const done = await body("build", { root, authorize: true, approveDownload: true, windowsHooks: h });
    expect(done.status, JSON.stringify(done)).toBe("EXECUTED");
    expect(seen.fetched).toEqual(["Newtonsoft.Json@13.0.4"]);
    expect(seen.staged).toBe(1);
    expect(seen.revocation.every(mode => mode === "offline")).toBe(true);
    expect(seen.ran.map((a) => a[1])).toEqual(["--version", "restore", "build"]);
    expect(seen.ran[1]).toEqual(expect.arrayContaining(["--source", "C:\\work\\.nuget\\feed", "--packages", "C:\\work\\.nuget\\packages", "--locked-mode"]));
    expect(done.dependency_notes.join(" ")).toContain("offline feed");
    expect(done.dependency_notes.join(" ")).toContain("fresh revocation status was not obtained");
  });

  it("the download question lists each item with its id, size and file, and the pinned 2019 image shows its measured size", async () => {
    const ask = await body("build", { root: project(), windowsHooks: hooks(probe({ windows_base: "ltsc2019" })) });
    const text = ask.reasons.join(" ");
    expect(text).toContain("[windows-base-image]");
    expect(text).toContain("about 6.0 GB unpacked");
    expect(text).toContain("from mcr.microsoft.com");
    expect(text).toContain("8.0.426-windowsservercore-ltsc2019");
    expect(text).toContain("skip_downloads");
  });

  it("skip_downloads windows-base-image: nothing is downloaded or built, the Windows part is left out with a note", async () => {
    calls.built = 0;
    const r = await body("build", { root: project(), skipDownloads: ["windows-base-image"], windowsHooks: hooks(probe({})) });
    expect(r.status).toBe("NOT_APPLICABLE");
    expect(r.reasons.join(" ")).toContain("You chose to skip the download of Windows .NET SDK image (windows-base-image)");
    expect(calls.built).toBe(0);
  });

  it("skip_downloads nuget-packages: the packages are not fetched and the Windows part is left out", async () => {
    const hash = createHash("sha512").update("pkg").digest("base64");
    const csproj = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>WinExe</OutputType><TargetFramework>net8.0-windows</TargetFramework><UseWPF>true</UseWPF></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.4" /></ItemGroup></Project>';
    const lock = JSON.stringify({ version: 1, dependencies: { "net8.0-windows": { "Newtonsoft.Json": { type: "Direct", requested: "[13.0.4, )", resolved: "13.0.4", contentHash: hash } } } });
    const h = hooks(probe({}), "sha256:" + "c".repeat(64));
    let fetched = 0;
    h.fetchNuget = async () => { fetched += 1; return { status: "FETCHED", fetched: 1, reused: 0, reasons: [] }; };
    const r = await body("build", { root: project({ "App.csproj": csproj, "packages.lock.json": lock }), authorize: true, skipDownloads: ["nuget-packages"], windowsHooks: h });
    expect(r.status).toBe("NOT_APPLICABLE");
    expect(r.reasons.join(" ")).toContain("(nuget-packages)");
    expect(fetched).toBe(0);
  });

  it("an id that matches no download is reported, not silently ignored", async () => {
    const r = await body("build", { root: project(), authorize: true, skipDownloads: ["nuget-pakages"], windowsHooks: hooks(probe({}), "sha256:" + "c".repeat(64)) });
    expect(r.dependency_notes.join(" ")).toContain("skip_downloads named 'nuget-pakages', which matches no download in this review");
  });

  describe("a Windows project beside a real Linux project (indeterminate): the question is posted through the client", () => {
    const mixed = () => project({ "package.json": JSON.stringify({ name: "x", version: "1.0.0" }), "package-lock.json": JSON.stringify({ name: "x", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "x", version: "1.0.0" } } }), ".nvmrc": "26.12.1\n" });
    const image = "sha256:" + "c".repeat(64);

    it("Windows only: records the chosen OS scope while co-located source association still blocks application execution", async () => {
      const asked: string[] = [];
      const r = await body("build", { root: mixed(), authorize: true, windowsHooks: hooks(probe({}), image), askPlatformScope: async (sets, message) => { asked.push(message, ...sets.map((s) => `${s.os}:${s.units.join(",")}`)); return { windows: true, linux: false }; } });
      expect(asked[0]).toContain("CDAS could not tell which OS this project is meant for");
      expect(asked).toContain("windows:dotnet:App.csproj");
      expect(asked.some((a) => a.startsWith("linux:node:"))).toBe(true);
      expect(r.status, JSON.stringify(r)).toBe("EXECUTION_FAILED");
      expect(r.commands).toEqual([]);
      expect(r.reasons.join(" ")).toContain("Project association or relationship requires resolution");
      expect(r.dependency_notes.join(" ")).toContain("Windows set tested on Windows; Linux set left out of the run");
    });

    it("both left out: nothing is built or run", async () => {
      calls.ran = [];
      const r = await body("build", { root: mixed(), authorize: true, windowsHooks: hooks(probe({}), image), askPlatformScope: async () => ({ windows: false, linux: false }) });
      expect(r.status).toBe("NOT_APPLICABLE");
      expect(r.reasons.join(" ")).toContain("Nothing was built or run, as you answered");
      expect(calls.ran).toEqual([]);
    });

    it("no answer (client cannot ask): the question comes back as a note and each set stays in its own OS", async () => {
      const r = await body("build", { root: mixed(), authorize: true, windowsHooks: hooks(probe({}), image), askPlatformScope: async () => null });
      expect(r.status, JSON.stringify(r)).toBe("EXECUTION_FAILED");
      expect(r.commands).toEqual([]);
      expect(r.reasons.join(" ")).toContain("Project association or relationship requires resolution");
      expect(r.dependency_notes.join(" ")).toContain("CDAS could not tell which OS this project is meant for");
      expect(r.dependency_notes.join(" ")).toContain("Docker is in Windows containers mode, so the Linux parts");
    });
  });

  it("the two plain questions", () => {
    expect(windowsSwitchQuestion(1)).toContain("The Linux part is done. This project also has a Windows part (1 project).");
    expect(windowsSwitchQuestion(2)).toContain("(2 projects)");
    expect(windowsSwitchQuestion(1)).toContain("CDAS does not switch Docker itself");
    expect(linuxSwitchQuestion()).toContain("Switch to Linux containers");
    const unit = (id: string, ecosystem: string, limitations: string[] = []) => ({ id, ecosystem, limitations }) as never;
    const q = mixedPlatformQuestion([unit("dotnet:App.csproj", "dotnet", ["Targets net8.0-windows, which needs Windows."])], [unit("python:(inferred)", "python")]);
    expect(q).toContain("Windows set: dotnet:App.csproj (dotnet)");
    expect(q).toContain("Linux set: python:(inferred) (python, guessed from loose files, no project file)");
    expect(q).toContain("meant to be tested in only one OS");
  });
});
