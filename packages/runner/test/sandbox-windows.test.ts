import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { testTempPath, testTempRoot } from "../../store/test/helpers.js";
import { setDefaultLogger, type Logger } from "@cdas/core";
import { describe, expect, it } from "vitest";
import type { DockerCli } from "../src/docker.js";
import { mintWindowsLocalReviewPermit } from "../src/env-approval.js";
import type { WindowsContainmentProbeResult } from "../src/env-windows.js";
import { runInSandbox, DEFAULT_SANDBOX } from "../src/sandbox.js";
import { DEFAULT_WINDOWS_SANDBOX, runInWindowsSandbox, validateWindowsConfig, verifyWindowsControls, verifyWindowsWorkspaceMounts, windowsCreateArgs, type WindowsRunSpec } from "../src/sandbox-windows.js";

const DIGEST = "sha256:" + "a".repeat(64);
const IMAGE = "cdas-env:windows-dotnet-8.0.426";
const permit = mintWindowsLocalReviewPermit(IMAGE, "r".repeat(64), DIGEST, "mcr.microsoft.com/dotnet/sdk:8.0.426-windowsservercore-ltsc2022");
const available: WindowsContainmentProbeResult = { schema: "cdas.env_windows_containment.v1", status: "AVAILABLE", daemon_os: "windows", isolation: "hyperv", network: "none", user: "ContainerUser", reasons: [] };
const wrongMode: WindowsContainmentProbeResult = { ...available, status: "WINDOWS_CONTAINMENT_UNAVAILABLE", daemon_os: "linux", reasons: ["This needs Windows containers. Docker is in Linux mode."] };
const spec = (over: Partial<WindowsRunSpec> = {}): WindowsRunSpec => ({ config: { image: IMAGE, ...DEFAULT_WINDOWS_SANDBOX }, environmentPermit: permit, workspaceDir: "E:\\ws\\snap", workspaceManifestSha256: "m".repeat(64), argv: ["dotnet", "build"], env: { CI: "true" }, timeoutMs: 5000, maxOutputBytes: 1000, ...over });

/** A bin that never exists: every docker call fails, so a test that reaches Docker shows up as a failure of its own. */
const deadCli: DockerCli = { bin: testTempPath(import.meta.url, "no-such-docker.exe"), env: {} };
const liveImage = process.env.CDAS_WINDOWS_SANDBOX_IMAGE;
const liveDigest = process.env.CDAS_WINDOWS_SANDBOX_DIGEST;

describe("Windows sandbox", () => {
  it("binds portable cwd without a shell and rejects workspace escapes", () => {
    const args = windowsCreateArgs(spec().config, "n", "l", spec({ cwd: "app/tests" }));
    expect(args[args.indexOf("-w") + 1]).toBe("C:\\work\\app\\tests");
    for (const cwd of ["../outside", "C:/outside", "/outside", "a/../b", "a\\b", "a//b", ".. /outside", "a/.../b", "a/nul.txt", "a/CON", "a/trailing ", "a/*"]) expect(() => windowsCreateArgs(spec().config, "n", "l", spec({ cwd }))).toThrow("cwd");
  });
  it("accepts only inspected Windows controls and working directory", () => {
    const actual = { HostConfig: { Isolation: "hyperv", NetworkMode: "none", Memory: 2048 * 1024 * 1024, NanoCpus: 2e9 }, Config: { User: "ContainerUser", WorkingDir: "C:\\work" } };
    expect(verifyWindowsControls(actual, spec())).toBe(true);
    for (const [key, value] of Object.entries({ Isolation: "process", NetworkMode: "nat", Memory: 0, NanoCpus: 0 })) expect(verifyWindowsControls({ ...actual, HostConfig: { ...actual.HostConfig, [key]: value } }, spec())).toBe(false);
    expect(verifyWindowsControls({ ...actual, Config: { ...actual.Config, User: "ContainerAdministrator" } }, spec())).toBe(false);
    expect(verifyWindowsControls(actual, spec({ cwd: "app" }))).toBe(false);
  });
  it("creates the container with the exact Windows contract: hyperv, no network, non-admin user, C:\\work", () => {
    const a = windowsCreateArgs({ image: IMAGE, memory_mb: 2048, cpus: 2 }, "n1", "lbl", { workspaceDir: "E:\\ws\\snap", workspaceWritable: true, env: { B: "2", A: "1" }, argv: ["dotnet", "test", "x.sln"] });
    expect(a).toEqual(["create", "--name", "n1", "--label", "cdas.run=lbl", "--label", `cdas.owner_pid=${process.pid}`, "--pull", "never", "--isolation", "hyperv", "--network", "none",
      "--memory", "2048m", "--cpus", "2", "--user", "ContainerUser", "-v", "E:\\ws\\snap:C:\\work:rw", "-w", "C:\\work",
      "--env", "A=1", "--env", "B=2", "--entrypoint", "dotnet", IMAGE, "test", "x.sln"]);
    expect(windowsCreateArgs({ image: IMAGE, memory_mb: 512, cpus: 1 }, "n", "l", { workspaceDir: "D:\\w", env: {}, argv: ["a"] })).toContain("D:\\w:C:\\work:ro");
  });

  it("accepts only the exact Windows workspace bind and permits Docker-managed image volumes", () => {
    const mounts = [
      { Type: "bind", Source: "e:/ws/snap/", Destination: "c:/WORK/", RW: false },
      { Type: "volume", Source: "anonymous", Destination: "C:\\cache", RW: true },
    ];
    expect(verifyWindowsWorkspaceMounts(mounts, "E:\\ws\\snap", false)).toBe(true);
    expect(verifyWindowsWorkspaceMounts([{ ...mounts[0], Source: "E:\\other" }], "E:\\ws\\snap", false)).toBe(false);
    expect(verifyWindowsWorkspaceMounts([{ ...mounts[0], Destination: "C:\\other" }], "E:\\ws\\snap", false)).toBe(false);
    expect(verifyWindowsWorkspaceMounts([{ ...mounts[0], RW: true }], "E:\\ws\\snap", false)).toBe(false);
    expect(verifyWindowsWorkspaceMounts([...mounts, { Type: "bind", Source: "E:\\extra", Destination: "C:\\extra", RW: false }], "E:\\ws\\snap", false)).toBe(false);
  });

  it("refuses a bad image name or limits", () => {
    expect(validateWindowsConfig({ image: IMAGE, ...DEFAULT_WINDOWS_SANDBOX })).toEqual([]);
    expect(validateWindowsConfig({ image: "ubuntu:latest", memory_mb: 100, cpus: 99 }).length).toBe(3);
  });

  it("does nothing without a permit, or with a permit for a different image", async () => {
    const none = await runInWindowsSandbox(spec({ environmentPermit: {} }), { cli: deadCli, probe: () => available });
    expect(none.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(none.reasons.join(" ")).toContain("verified execution permit");
    const other = await runInWindowsSandbox(spec({ config: { image: "cdas-env:other", ...DEFAULT_WINDOWS_SANDBOX } }), { cli: deadCli, probe: () => available });
    expect(other.reasons.join(" ")).toContain("does not authorize this Windows image");
  });

  it("says plainly that Docker is in the wrong mode and never touches Docker", async () => {
    const r = await runInWindowsSandbox(spec(), { cli: deadCli, probe: () => wrongMode });
    expect(r.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(r.exit_code).toBeNull();
    expect(r.reasons.join(" ")).toContain("Docker is in Linux mode");
  });

  it("stops (without starting anything) when the image is not present", async () => {
    const r = await runInWindowsSandbox(spec(), { cli: deadCli, probe: () => available });
    expect(r.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(r.reasons.join(" ")).toContain("is not present locally");
    expect(r.evidence.network).toBe("none");
    expect(r.evidence.user).toBe("ContainerUser");
  });

  it("a Windows permit cannot be used by the Linux sandbox", async () => {
    const r = await runInSandbox({ config: { ...DEFAULT_SANDBOX, image: IMAGE }, environmentPermit: permit, workspaceDir: "E:\\ws", workspaceManifestSha256: "m".repeat(64), argv: ["node"], env: {}, timeoutMs: 1000, maxOutputBytes: 100 }, deadCli);
    expect(r.outcome).toBe("SANDBOX_UNAVAILABLE");
  });

  it.skipIf(process.env.CDAS_WINDOWS_SANDBOX_INTEGRATION !== "1" || !liveImage || !liveDigest)("verifies real Windows bind access as ContainerUser before running the workload", async () => {
    const workspaceDir = mkdtempSync(join(testTempRoot(import.meta.url), "windows-sandbox-live-"));
    const imageDigest = liveDigest!;
    const livePermit = mintWindowsLocalReviewPermit(liveImage!, "live-windows-sandbox-verification", imageDigest, "local Windows CDAS environment image");
    const events: Array<{ event: string; fields?: Record<string, unknown> }> = [];
    const logger: Logger = { event: (event, fields) => { events.push({ event, fields }); } };
    setDefaultLogger(logger);
    try {
      const result = await runInWindowsSandbox(spec({
        config: { image: liveImage!, ...DEFAULT_WINDOWS_SANDBOX },
        environmentPermit: livePermit,
        workspaceDir,
        workspaceWritable: true,
        argv: ["cmd.exe", "/d", "/c", "echo CDAS_WINDOWS_SANDBOX_WORKLOAD_OK"],
        // The timeout includes Hyper-V cold startup, independently of the access probe.
        timeoutMs: 60_000,
      }));
      const diagnosticEvents = events.filter(({ event, fields }) => event === "runner.windows_sandbox.mount_access_failed" || event === "runner.windows_sandbox.mount_access_verified" || event === "docker.exec.timeout" || event === "docker.exec.system_failure" || (event === "docker.exec.start" && fields?.command === "start") || (event === "docker.exec.failed" && fields?.command === "start"));
      expect(result.outcome, `${result.reasons.join("; ")}\n${JSON.stringify(diagnosticEvents, null, 2)}`).toBe("EXITED");
      expect(result.exit_code).toBe(0);
      expect(result.stdout).toContain("CDAS_WINDOWS_SANDBOX_WORKLOAD_OK");
      expect(result.evidence.cleanup_verified).toBe(true);
    } finally {
      setDefaultLogger({ event: () => {} });
      rmSync(workspaceDir, { recursive: true, force: true });
    }
  }, 300_000);
});
