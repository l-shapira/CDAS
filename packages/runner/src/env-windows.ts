import { dockerCheckedRunAsync } from "./docker-run.js";
import { DockerActionUnverified } from "./docker-queue.js";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { fetchWithRetry, guardedMkdir, guardedWriteFile, hashJson, defaultLogger, logSwallowed, systemClockNowMs, systemClock } from "@cdas/core";
import { DOTNET_WINDOWS_2019_SDK_IMAGES, DOTNET_WINDOWS_SDK_IMAGES } from "./dotnet-images.js";
import { ENV_DEFAULTS } from "./env-defaults.js";
import { PYTHON_WINDOWS_DIR, PYTHON_WINDOWS_EXE, closestPythonWindowsBuild } from "./python-windows.js";
import type { EnvResolution } from "./env-resolve.js";
import { MAX_IMAGE_BUILD_TIMEOUT_MS, type DockerCommandExecutor, type DockerCommandResult } from "./env-build.js";

/**
 * Stage 15e Windows Environment Family (D5).
 *
 * Defines:
 * 1. The Windows containment contract (`cdas.env_windows_containment.v1`): Hyper-V isolation (`--isolation=hyperv`),
 *    `--network=none`, `--User ContainerUser`, memory/CPU limits, and daemon `OSType === "windows"` verification.
 *    Fails closed with `WINDOWS_CONTAINMENT_UNAVAILABLE` when the active Docker daemon is in Linux mode or Hyper-V
 *    isolation is unavailable.
 * 2. Deterministic Windows recipe & Dockerfile generation (`cdas.env_windows_recipe.v1`) for Windows-targeted `.NET`
 *    (`net8.0-windows`, WPF/WinForms) and Win32/MSVC C++ (`CMake` + `windowsservercore-ltsc2022`).
 */

export const WINDOWS_RECIPE_SCHEMA = "cdas.env_windows_recipe.v1";
export const WINDOWS_CONTAINMENT_SCHEMA = "cdas.env_windows_containment.v1";

/** Which Windows Server Core base the host can run: ltsc2022 (build 20348+), or ltsc2019 on older Windows 10 under Hyper-V isolation. */
export type WindowsBase = "ltsc2022" | "ltsc2019";

export interface WindowsEnvironmentRecipe {
  schemaVersion: typeof WINDOWS_RECIPE_SCHEMA;
  platform: { os: "windows"; architecture: "amd64"; osversion: WindowsBase; isolation: "hyperv" };
  baseImage: { reference: string; digest: string; tag: string };
  ecosystems: Array<{
    name: "dotnet" | "cpp" | "node" | "python";
    sdkVersion: string;
    targetFrameworks: string[];
    cmakeVersion: string | null;
    cxxStandard: string | null;
    nodeVersion: string | null;
    /** Set only on a python entry (absent elsewhere, so existing recipe hashes are unchanged). */
    pythonVersion?: string;
  }>;
  /** `stripComponents` is how many leading folders tar removes (default 1); the python.org embeddable zip has none. */
  archives: Array<{ id: string; url: string; algorithm: "sha256" | "sha512"; digest: string; destination: string; stripComponents?: number }>;
  dependencyDigests: string[];
}

export interface WindowsContainmentProbeResult {
  schema: typeof WINDOWS_CONTAINMENT_SCHEMA;
  status: "AVAILABLE" | "READY" | "WINDOWS_CONTAINMENT_UNAVAILABLE";
  daemon_os: string | null;
  isolation: "hyperv";
  network: "none";
  user: "ContainerUser";
  reasons: string[];
  /** Set when status is AVAILABLE; absent in older callers, which means ltsc2022. */
  windows_base?: WindowsBase;
  /** Set when a non-default Docker context (e.g. desktop-windows) provides the Windows daemon. */
  docker_context?: string;
}

function defaultWindowsDocker(deadlineMs?: number): DockerCommandExecutor {
  return (args, env, signal) => {
    const isHeavy = args[0] === "pull" || args[0] === "build";
    const remaining = deadlineMs === undefined ? undefined : Math.max(1, deadlineMs - systemClockNowMs());
    const baseTimeout = isHeavy ? MAX_IMAGE_BUILD_TIMEOUT_MS : 240_000;
    const timeoutMs = remaining === undefined ? baseTimeout : Math.min(baseTimeout, remaining);
    return dockerCheckedRunAsync(args, env, timeoutMs, signal);
  };
}

const defaultDocker: DockerCommandExecutor = defaultWindowsDocker();

/** execFileSync throws with stdout/stderr Buffers attached; this pulls out whatever text is available for diagnostics. */
function dockerErrorDetail(error: unknown): string {
  if (error instanceof DockerActionUnverified) return error.message;
  if (error && typeof error === "object") {
    const e = error as { code?: string; cause?: { code?: string; timedOut?: boolean } };
    if (e.cause?.timedOut) return "Docker command timed out; process output is withheld from diagnostics";
    if (e.cause?.code) return `Docker command failed (${e.cause.code}); process output is withheld from diagnostics`;
    if (e.code) return `Docker command failed (${e.code}); process output is withheld from diagnostics`;
  }
  return "Docker command failed; process output is withheld from diagnostics";
}

/** Shown to the user when a Windows-only run is not possible (Stage 10.9 guide quotes this text). */
export const WINDOWS_MODE_PLAIN_MESSAGE = "This needs Windows containers. Docker is in Linux mode. Right-click the Docker icon and choose Switch to Windows containers. If that option is missing, turn on the Windows Containers feature and restart. Your review continues from source meanwhile.";

/** A host at build 20348 (Windows 11 or Server 2022) or newer runs the ltsc2022 images. */
export const WINDOWS_MIN_HOST_BUILD = 20348;
/** An older host from build 17763 (Windows 10 version 1809) runs the ltsc2019 images, always under Hyper-V isolation. */
export const WINDOWS_2019_MIN_HOST_BUILD = 17763;
export const WINDOWS_HOST_TOO_OLD_MESSAGE = "This needs a newer Windows. The Windows container images CDAS uses need Windows 10 version 1809 or newer (Windows 11 and Windows Server 2022 also work), and this computer is older. Your review continues from source meanwhile.";
export const WINDOWS_NET10_NEEDS_NEWER_MESSAGE = "The Windows part of this project needs .NET 10, and this computer's Windows (before Windows 11) can only run .NET 8 in containers. The Windows part was not built or run. Your review continues from source meanwhile.";

/** The Windows base this host build can run, or null when it is too old. */
export function windowsBaseForHostBuild(build: number | null): WindowsBase | null {
  if (build === null || build >= WINDOWS_MIN_HOST_BUILD) return "ltsc2022";
  return build >= WINDOWS_2019_MIN_HOST_BUILD ? "ltsc2019" : null;
}

/** Reads the host Windows build number from the Windows daemon (its kernel version looks like `10.0 19045 (...)`). */
export async function windowsHostBuild(docker: DockerCommandExecutor = defaultDocker, signal?: AbortSignal, env?: NodeJS.ProcessEnv): Promise<number | null> {
  try {
    const m = /^\d+\.\d+\s+(\d+)/.exec((await docker(["info", "--format", "{{.KernelVersion}}"], env, signal)).stdout.trim());
    return m ? Number(m[1]) : null;
  } catch (e) { logSwallowed("env_windows.windows_host_build_failed", e);
    return null;
  }
}

/** Discovers a running Windows Docker context (e.g. desktop-windows) when the default context is not Windows. */
async function discoverWindowsDockerContext(docker: DockerCommandExecutor, signal?: AbortSignal): Promise<string | null> {
  let raw = "";
  try {
    raw = (await docker(["context", "ls", "--format", "{{.Name}}"], undefined, signal)).stdout;
  } catch {
    return null;
  }
  const names = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((name) => /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name) && name !== "default" && name !== "desktop-linux");
  const ordered = [
    ...names.filter((n) => n === "desktop-windows"),
    ...names.filter((n) => n !== "desktop-windows" && /win/i.test(n)),
    ...names.filter((n) => n !== "desktop-windows" && !/win/i.test(n)),
  ];
  for (const ctx of ordered) {
    try {
      const os = (await docker(["info", "--format", "{{.OSType}}"], { DOCKER_CONTEXT: ctx }, signal)).stdout.trim().toLowerCase();
      if (os === "windows") return ctx;
    } catch {
      // Context unavailable or stopped; continue probing remaining contexts.
    }
  }
  return null;
}

/** Probes whether the active Docker daemon (or a running Windows Docker context) supports Stage 15e Windows containers with Hyper-V isolation. */
export async function probeWindowsContainment(docker: DockerCommandExecutor = defaultDocker, signal?: AbortSignal): Promise<WindowsContainmentProbeResult> {
  let daemonOs: string | null = null;
  let dockerContext: string | undefined;
  try {
    daemonOs = (await docker(["info", "--format", "{{.OSType}}"], undefined, signal)).stdout.trim().toLowerCase();
  } catch (e) { logSwallowed("env_windows.probe_windows_containment_failed", e);
    return {
      schema: WINDOWS_CONTAINMENT_SCHEMA,
      status: "WINDOWS_CONTAINMENT_UNAVAILABLE",
      daemon_os: null,
      isolation: "hyperv",
      network: "none",
      user: "ContainerUser",
      reasons: [`WINDOWS_CONTAINMENT_UNAVAILABLE: ${dockerErrorDetail(e)}`],
    };
  }
  if (daemonOs !== "windows") {
    const discovered = await discoverWindowsDockerContext(docker, signal);
    if (discovered) {
      dockerContext = discovered;
      daemonOs = "windows";
      defaultLogger.event("runner.env_windows.context_selected", { docker_context: discovered, daemon_os: "windows" });
    } else {
      return {
        schema: WINDOWS_CONTAINMENT_SCHEMA,
        status: "WINDOWS_CONTAINMENT_UNAVAILABLE",
        daemon_os: daemonOs,
        isolation: "hyperv",
        network: "none",
        user: "ContainerUser",
        reasons: [`WINDOWS_CONTAINMENT_UNAVAILABLE: active Docker daemon OSType is '${daemonOs}', but Stage 15e Windows container execution requires OSType 'windows' with --isolation=hyperv`, WINDOWS_MODE_PLAIN_MESSAGE],
      };
    }
  }
  const ctxEnv = dockerContext ? { DOCKER_CONTEXT: dockerContext } : undefined;
  const build = await windowsHostBuild(docker, signal, ctxEnv);
  const windowsBase = windowsBaseForHostBuild(build);
  if (windowsBase === null) {
    return {
      schema: WINDOWS_CONTAINMENT_SCHEMA,
      status: "WINDOWS_CONTAINMENT_UNAVAILABLE",
      daemon_os: daemonOs,
      isolation: "hyperv",
      network: "none",
      user: "ContainerUser",
      reasons: [`WINDOWS_CONTAINMENT_UNAVAILABLE: host Windows build ${build} is older than ${WINDOWS_2019_MIN_HOST_BUILD}, so no CDAS Windows image can run`, WINDOWS_HOST_TOO_OLD_MESSAGE],
    };
  }
  try {
    const isolationInfo = (await docker(["info", "--format", "{{json .Isolation}}"], ctxEnv, signal)).stdout.trim().toLowerCase();
    if (!isolationInfo.includes("hyperv") && !isolationInfo.includes("process")) {
      return {
        schema: WINDOWS_CONTAINMENT_SCHEMA,
        status: "WINDOWS_CONTAINMENT_UNAVAILABLE",
        daemon_os: daemonOs,
        isolation: "hyperv",
        network: "none",
        user: "ContainerUser",
        reasons: [`WINDOWS_CONTAINMENT_UNAVAILABLE: Windows daemon does not report hyperv/process isolation (${isolationInfo})`],
      };
    }
  } catch (e) { logSwallowed("env_windows.probe_windows_containment_failed_2", e);
    return {
      schema: WINDOWS_CONTAINMENT_SCHEMA,
      status: "WINDOWS_CONTAINMENT_UNAVAILABLE",
      daemon_os: daemonOs,
      isolation: "hyperv",
      network: "none",
      user: "ContainerUser",
      reasons: ["WINDOWS_CONTAINMENT_UNAVAILABLE: unable to verify Hyper-V isolation support from daemon"],
    };
  }
  return {
    schema: WINDOWS_CONTAINMENT_SCHEMA,
    status: "AVAILABLE",
    daemon_os: "windows",
    isolation: "hyperv",
    network: "none",
    user: "ContainerUser",
    reasons: [],
    windows_base: windowsBase,
    ...(dockerContext ? { docker_context: dockerContext } : {}),
  };
}

/** Plans a deterministic Stage 15e Windows environment recipe for Windows-targeted `.NET` (`net8.0-windows`) or Win32 `CMake` units. */
export function planWindowsEnvironmentRecipe(
  resolution: EnvResolution,
  optionsOrSdk?: "8.0.426" | "10.0.402" | { preferredDotnetSdk?: "8.0.426" | "10.0.402"; containmentProbe?: WindowsContainmentProbeResult },
): {
  status: "READY" | "READY_FOR_FETCH" | "NEEDS_SPECIFICATION" | "WINDOWS_CONTAINMENT_UNAVAILABLE";
  recipe: WindowsEnvironmentRecipe | null;
  recipe_hash: string | null;
  reasons: string[];
  blockers: Array<{ code: string; message: string }>;
} {
  const preferredDotnetSdk = typeof optionsOrSdk === "string" ? optionsOrSdk : optionsOrSdk?.preferredDotnetSdk;
  const containmentProbe = typeof optionsOrSdk === "object" && optionsOrSdk !== null ? optionsOrSdk.containmentProbe : undefined;
  if (containmentProbe?.status === "WINDOWS_CONTAINMENT_UNAVAILABLE") {
    const reasons = containmentProbe.reasons.length ? [...containmentProbe.reasons] : ["WINDOWS_CONTAINMENT_UNAVAILABLE"];
    return {
      status: "WINDOWS_CONTAINMENT_UNAVAILABLE",
      recipe: null,
      recipe_hash: null,
      reasons,
      blockers: reasons.map((message) => ({ code: "WINDOWS_CONTAINMENT_UNAVAILABLE", message })),
    };
  }
  const windowsUnits = resolution.units.filter((u) => u.status === "UNSUPPORTED_PLATFORM" || u.limitations.some((l) => l.includes("Stage 15e Windows")) || u.ecosystem === "node" || u.ecosystem === "python");
  if (!windowsUnits.length) {
    return {
      status: "NEEDS_SPECIFICATION",
      recipe: null,
      recipe_hash: null,
      reasons: ["no Windows-targeted units present in resolution"],
      blockers: [{ code: "NEEDS_SPECIFICATION", message: "no Windows-targeted units present in resolution" }],
    };
  }
  const reasons: string[] = [];
  const notices: string[] = [];
  const ecosystems: WindowsEnvironmentRecipe["ecosystems"] = [];
  const archives: WindowsEnvironmentRecipe["archives"] = [];
  const windowsBase: WindowsBase = containmentProbe?.windows_base ?? "ltsc2022";
  // The ltsc2019 base only has .NET 8 as a released SDK, so it overrides any other preference.
  let selectedSdk: "8.0.426" | "10.0.402" = windowsBase === "ltsc2019" ? "8.0.426" : preferredDotnetSdk ?? "8.0.426";

  for (const unit of windowsUnits) {
    if (unit.ecosystem === "dotnet") {
      const sdkComp = unit.components.find((c) => c.name === "dotnet-sdk");
      const tfms = sdkComp?.declarations.filter((d) => d.kind === "dotnet.target_framework").map((d) => d.value) ?? [];
      if (!tfms.length) {
        reasons.push(`${unit.id}: missing target framework declaration`);
        continue;
      }
      const usesNet8 = tfms.every((t) => /^net8\.0(?:-windows(?:\d+(?:\.\d+)*)?)?$/i.test(t));
      const explicitVersion = sdkComp?.version === "8.0.426" || sdkComp?.version === "10.0.402" ? sdkComp.version : null;
      if (windowsBase === "ltsc2019" && !usesNet8) {
        reasons.push(`${unit.id}: ${WINDOWS_NET10_NEEDS_NEWER_MESSAGE}`);
        continue;
      }
      selectedSdk = windowsBase === "ltsc2019" ? "8.0.426" : preferredDotnetSdk ?? (usesNet8 ? "8.0.426" : explicitVersion ?? "10.0.402");
      ecosystems.push({
        name: "dotnet",
        sdkVersion: selectedSdk,
        targetFrameworks: [...new Set(tfms)].sort(),
        cmakeVersion: null,
        cxxStandard: null,
        nodeVersion: null,
      });
    } else if (unit.ecosystem === "node") {
      // Node is OS-agnostic; it only takes the Windows path when the active Docker daemon is already in
      // Windows-containers mode (see windowsUnits() and the MCP routing in environment-windows.ts). The pinned
      // Windows Node archive runs on the same Windows Server Core base already pulled for .NET, so no second
      // base image needs fetching or pinning.
      const nodeComp = unit.components.find((c) => c.name === "node");
      const nodeVersion = nodeComp?.version ?? ENV_DEFAULTS.node.version;
      const winNode = ENV_DEFAULTS.node.windows_artifact;
      archives.push({
        id: `node-${nodeVersion}-windows-x64`,
        url: winNode.url,
        algorithm: winNode.algorithm,
        digest: winNode.digest,
        destination: "C:/opt/node",
      });
      ecosystems.push({
        name: "node",
        sdkVersion: selectedSdk,
        targetFrameworks: [],
        cmakeVersion: null,
        cxxStandard: null,
        nodeVersion,
      });
    } else if (unit.ecosystem === "python") {
      // Use an exact version when shipped for Windows; otherwise use the closest version already available in the Windows runtime set.
      const pyComp = unit.components.find((c) => c.name === "python");
      const selectedPython = pyComp?.status === "RESOLVED" ? closestPythonWindowsBuild(pyComp.version) : undefined;
      const build = selectedPython?.build;
      if (!build) {
        reasons.push(`${unit.id}: Python ${pyComp?.version ?? "(unresolved)"} could not be mapped to an available Windows runtime`);
        continue;
      }
      if (selectedPython.substituted) notices.push(`${unit.id}: Python ${pyComp!.version} has no exact Windows build; using the closest available Windows runtime ${build.python}. Results may differ from the declared runtime.`);
      // Parity with the Linux planner (env-recipe.ts): locked wheels are not installed anywhere yet, so a project that needs
      // them is said so plainly instead of being run without its packages.
      if (unit.dependencies.lockfiles.length > 0 || unit.dependencies.status !== "EVIDENCE_AVAILABLE") {
        reasons.push(`${unit.id}: PYTHON_DEPENDENCY_INSTALL_UNSUPPORTED: this project declares Python packages, and CDAS has no Python offline-install step yet (Linux or Windows), so it was not run`);
        continue;
      }
      archives.push({
        id: `python-${build.python}-windows-x64`,
        url: build.url,
        algorithm: build.algorithm,
        digest: build.digest,
        destination: PYTHON_WINDOWS_DIR,
        stripComponents: 0,
      });
      ecosystems.push({
        name: "python",
        sdkVersion: selectedSdk,
        targetFrameworks: [],
        cmakeVersion: null,
        cxxStandard: null,
        nodeVersion: null,
        pythonVersion: build.python,
      });
    } else if (unit.ecosystem === "cmake") {
      const cxxStd = unit.components.find((c) => c.name === "cxx-standard");
      const cmakeComp = unit.components.find((c) => c.name === "cmake");
      if (cxxStd?.status !== "RESOLVED" || !cxxStd.version) {
        reasons.push(`${unit.id}: C++ standard is unresolved`);
        continue;
      }
      const cmakeVer = cmakeComp?.version ?? ENV_DEFAULTS.cmake.version;
      const winCmake = ENV_DEFAULTS.cmake.artifacts["windows-x86_64"];
      archives.push({
        id: `cmake-${cmakeVer}-windows-x86_64`,
        url: winCmake.url,
        algorithm: winCmake.algorithm,
        digest: winCmake.digest,
        destination: "C:/opt/cmake",
      });
      ecosystems.push({
        name: "cpp",
        sdkVersion: selectedSdk,
        targetFrameworks: [],
        cmakeVersion: cmakeVer,
        cxxStandard: cxxStd.version,
        nodeVersion: null,
      });
    }
  }

  if (reasons.length || !ecosystems.length) {
    return {
      status: "NEEDS_SPECIFICATION",
      recipe: null,
      recipe_hash: null,
      reasons,
      blockers: reasons.map((message) => ({ code: "NEEDS_SPECIFICATION", message })),
    };
  }

  const winImage = windowsBase === "ltsc2019" ? DOTNET_WINDOWS_2019_SDK_IMAGES["8.0.426"] : DOTNET_WINDOWS_SDK_IMAGES[selectedSdk];
  const dependencyDigests = [...new Set([
    `sha256:${winImage.digest}`,
    ...archives.map((a) => `${a.algorithm}:${a.digest}`),
  ])].sort();

  const recipe: WindowsEnvironmentRecipe = {
    schemaVersion: WINDOWS_RECIPE_SCHEMA,
    platform: { os: "windows", architecture: "amd64", osversion: windowsBase, isolation: "hyperv" },
    baseImage: { reference: winImage.reference, digest: winImage.digest, tag: winImage.tag },
    ecosystems,
    archives,
    dependencyDigests,
  };
  const recipeHash = hashJson(recipe);
  return { status: "READY_FOR_FETCH", recipe, recipe_hash: recipeHash, reasons: notices, blockers: [] };
}

/** Renders the deterministic Stage 15e Windows Server Core Dockerfile. */
export function renderWindowsEnvironmentDockerfile(recipe: WindowsEnvironmentRecipe): string {
  const lines = [
    `FROM ${recipe.baseImage.reference}`,
    "USER ContainerAdministrator",
    "WORKDIR C:/opt/cdas",
  ];
  for (const archive of recipe.archives) {
    lines.push(`COPY archives/${archive.id}.zip C:/Windows/Temp/${archive.id}.zip`);
    lines.push(`RUN powershell -NoProfile -NonInteractive -Command "$ProgressPreference = 'SilentlyContinue'; if ((Get-FileHash -Algorithm ${archive.algorithm.toUpperCase()} 'C:/Windows/Temp/${archive.id}.zip').Hash.ToLower() -ne '${archive.digest}') { exit 1 }; New-Item -ItemType Directory -Force '${archive.destination}' | Out-Null; tar -xf 'C:/Windows/Temp/${archive.id}.zip' --strip-components=${archive.stripComponents ?? 1} -C '${archive.destination}'; Remove-Item -Force 'C:/Windows/Temp/${archive.id}.zip'"`);
  }
  if (recipe.archives.some((a) => a.id.startsWith("cmake-"))) {
    lines.push("RUN setx /M PATH \"%PATH%;C:\\opt\\cmake\\bin\"");
  }
  if (recipe.archives.some((a) => a.id.startsWith("node-"))) {
    lines.push("RUN setx /M PATH \"%PATH%;C:\\opt\\node\"");
  }
  if (recipe.archives.some((a) => a.id.startsWith("python-"))) {
    lines.push("RUN setx /M PATH \"%PATH%;C:\\opt\\python\"");
  }
  lines.push(
    "ENV DOTNET_CLI_TELEMETRY_OPTOUT=1",
    "ENV DOTNET_NOLOGO=1",
    "ENV DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1",
    "ENV EnableWindowsTargeting=true",
    "USER ContainerUser",
  );
  return `${lines.join("\n")}\n`;
}

export interface WindowsEnvironmentBuildResult {
  schema: "cdas.env_windows_build_result.v1";
  status: "IMAGE_VALIDATED" | "BUILD_FAILED" | "WINDOWS_CONTAINMENT_UNAVAILABLE";
  recipe_hash: string;
  image_tag: string;
  image_digest: string | null;
  platform: "windows/amd64";
  isolation: "hyperv";
  base_image: string;
  probes: Array<{ component: string; expected: string; actual: string | null; status: "PASS" | "FAIL" }>;
  failure_code: string | null;
  /** Raw docker stderr/stdout tail captured at the point of failure; null on success or when nothing was captured. */
  failure_detail: string | null;
}

/**
 * Fetches verified Windows archives, pulls the digest-pinned Windows Server Core base image on a Windows daemon,
 * builds `cdas-env:<recipeHash>` with `--network=none --platform=windows/amd64`, and probes toolchain versions.
 */
export async function buildWindowsEnvironmentImage(
  recipe: WindowsEnvironmentRecipe,
  recipeHash: string,
  cacheRoot: string,
  docker?: DockerCommandExecutor,
  signal?: AbortSignal,
  deadlineMs?: number,
): Promise<WindowsEnvironmentBuildResult> {
  const execDocker = docker ?? defaultWindowsDocker(deadlineMs);
  let dockerEnv: NodeJS.ProcessEnv | undefined;
  const imageTag = `cdas-env:${recipeHash}`;
  const diagnosticsDir = join(cacheRoot, "docker-diagnostics");
  const diagnosticsFile = join(diagnosticsDir, `windows-build-${systemClock.nowIso().replace(/[:.]/g, "-")}-${recipeHash.slice(0, 12)}.jsonl`);
  const diagnostic = (record: Record<string, unknown>): void => {
    if (!isAbsolute(cacheRoot)) return;
    try { mkdirSync(diagnosticsDir, { recursive: true }); appendFileSync(diagnosticsFile, `${JSON.stringify({ at: systemClock.nowIso(), ...record })}\n`, "utf8"); }
    catch (e) { logSwallowed("env_windows.diagnostic_write_failed", e, { recipe_hash: recipeHash }, "WARN"); }
  };
  const runDocker = async (stage: string, args: string[], commandSignal?: AbortSignal, envOverride?: NodeJS.ProcessEnv): Promise<DockerCommandResult> => {
    const started = systemClockNowMs();
    diagnostic({ event: "docker.windows.command.start", stage, command: args.slice(0, 2), args_count: args.length });
    defaultLogger.event("runner.env_windows.command_start", { recipe_hash: recipeHash, stage, args_count: args.length });
    try {
      const result = await execDocker(args, envOverride ?? dockerEnv, commandSignal ?? signal);
      diagnostic({ event: "docker.windows.command.end", stage, elapsed_ms: systemClockNowMs() - started, stdout_bytes: Buffer.byteLength(result.stdout), stderr_bytes: Buffer.byteLength(result.stderr) });
      return result;
    } catch (error) {
      diagnostic({ event: "docker.windows.command.failed", stage, elapsed_ms: systemClockNowMs() - started, failure_detail: dockerErrorDetail(error) });
      defaultLogger.event("runner.env_windows.command_failed", { recipe_hash: recipeHash, stage, elapsed_ms: systemClockNowMs() - started, failure_detail: dockerErrorDetail(error) }, "ERROR");
      throw error;
    }
  };
  diagnostic({ event: "docker.windows.build.context", recipe_hash: recipeHash, diagnostics_file: diagnosticsFile, image_tag: imageTag, image: recipe.baseImage.reference, image_digest: recipe.baseImage.digest, image_reason: "Stage 15 Windows resolver selected the pinned Windows Server Core image for detected Windows-targeted projects", os: "windows", architecture: "amd64", platform: "windows/amd64", isolation: "hyperv", network: "none", host_os: process.platform, host_architecture: process.arch, languages: recipe.ecosystems.map((e) => e.name), requirements: recipe.ecosystems, intended_action: "Stage 15 Windows build/test commands; actual command list is logged by the container plan", archive_requirements: recipe.archives.map((a) => ({ id: a.id, destination: a.destination, digest: a.digest, algorithm: a.algorithm })) });
  defaultLogger.event("runner.env_windows.build_context", { recipe_hash: recipeHash, diagnostics_file: diagnosticsFile, image: recipe.baseImage.reference, image_digest: recipe.baseImage.digest, os: "windows", architecture: "amd64", platform: "windows/amd64", host_os: process.platform, languages: recipe.ecosystems.map((e) => e.name).join(","), requirements: recipe.ecosystems.map((e) => `${e.name}:sdk=${e.sdkVersion},cmake=${e.cmakeVersion ?? "n/a"},node=${e.nodeVersion ?? "n/a"},python=${e.pythonVersion ?? "n/a"}`).join(";").slice(0, 350) });
  const fail = (status: WindowsEnvironmentBuildResult["status"], code: string, detail: string | null = null): WindowsEnvironmentBuildResult => {
    diagnostic({ event: "docker.windows.build.result", status, failure_code: code, failure_detail: detail, image: recipe.baseImage.reference, os: "windows", architecture: "amd64", platform: "windows/amd64" });
    defaultLogger.event("runner.env_windows.build_result", { recipe_hash: recipeHash, status, failure_code: code, failure_detail: detail?.slice(-500) || undefined, diagnostics_file: diagnosticsFile }, status === "IMAGE_VALIDATED" ? "INFO" : "WARN");
    return { schema: "cdas.env_windows_build_result.v1", status, recipe_hash: recipeHash, image_tag: imageTag, image_digest: null, platform: "windows/amd64", isolation: "hyperv", base_image: recipe.baseImage.reference, probes: [], failure_code: code, failure_detail: detail };
  };
  if (!isAbsolute(cacheRoot)) return fail("BUILD_FAILED", "CACHE_ROOT_INVALID");
  const containment = await probeWindowsContainment((args, env, commandSignal) => runDocker("containment-probe", args, commandSignal, env), signal);
  diagnostic({ event: "docker.windows.containment", status: containment.status, daemon_os: containment.daemon_os, docker_context: containment.docker_context ?? null, isolation: containment.isolation, reasons: containment.reasons });
  if (containment.status === "WINDOWS_CONTAINMENT_UNAVAILABLE") {
    return fail("WINDOWS_CONTAINMENT_UNAVAILABLE", "WINDOWS_CONTAINMENT_UNAVAILABLE");
  }
  if (containment.docker_context) dockerEnv = { DOCKER_CONTEXT: containment.docker_context };

  try {
    await runDocker("base-image-pull", ["pull", "--platform=windows/amd64", recipe.baseImage.reference]);
  } catch (error) { logSwallowed("env_windows.fail_failed", error);
    return fail("BUILD_FAILED", "BASE_IMAGE_PULL_FAILED", dockerErrorDetail(error));
  }

  const contextDir = resolve(cacheRoot, "environments", recipeHash, "context");
  const archivesDir = join(contextDir, "archives");
  try { guardedMkdir("env_windows.mkdir", archivesDir); } catch (error) { return fail("BUILD_FAILED", "CACHE_ROOT_INVALID", dockerErrorDetail(error)); }

  for (const archive of recipe.archives) {
    const archiveStarted = systemClockNowMs();
    const destPath = join(archivesDir, `${archive.id}.zip`);
    let bytes: Uint8Array | null = null;
    if (existsSync(destPath)) {
      try {
        const existing = readFileSync(destPath);
        if (createHash(archive.algorithm).update(existing).digest("hex") === archive.digest) {
          bytes = existing;
          diagnostic({ event: "docker.windows.archive.reused", id: archive.id, path: destPath, bytes: existing.byteLength, digest: archive.digest });
        } else {
          logSwallowed("env_windows.cached_archive_bad", new Error(`the saved copy of '${archive.id}' does not match its checksum, so it is downloaded again`), {}, "WARN");
        }
      } catch (e) { logSwallowed("env_windows.cached_archive_unreadable", e, { archive: archive.id }, "WARN"); }
    }
    if (!bytes) {
      diagnostic({ event: "docker.windows.archive.fetch_start", id: archive.id, source_host: new URL(archive.url).hostname, destination: destPath, expected_digest: archive.digest, algorithm: archive.algorithm, timeout_ms: 600_000, attempts_allowed: 2 });
      // CORRECTION: a download whose checksum does not match is most often cut short; download it once more before giving up.
      for (let attempt = 0; attempt < 2 && !bytes; attempt++) {
        let currentUrl = new URL(archive.url);
        let resp: Response | null = null;
        try {
          for (let hop = 0; hop <= 5; hop++) {
            resp = await fetchWithRetry("env_windows.archive_fetch", currentUrl.toString(), { redirect: "manual" }, { timeoutMs: 600_000 });
            if ([301, 302, 303, 307, 308].includes(resp.status)) {
              const loc = resp.headers.get("location");
              if (!loc || hop === 5) return fail("BUILD_FAILED", "ARCHIVE_FETCH_FAILED", `too many redirects, or a redirect with no address, for '${archive.id}'`);
              currentUrl = new URL(loc, currentUrl);
              continue;
            }
            break;
          }
          diagnostic({ event: "docker.windows.archive.http_response", id: archive.id, attempt: attempt + 1, source_host: currentUrl.hostname, status: resp?.status, ok: resp?.ok, elapsed_ms: systemClockNowMs() - archiveStarted });
          if (!resp?.ok) return fail("BUILD_FAILED", "ARCHIVE_FETCH_FAILED", `'${archive.id}' answered HTTP ${String(resp?.status)}`);
          const got = new Uint8Array(await resp.arrayBuffer());
          if (createHash(archive.algorithm).update(got).digest("hex") === archive.digest) { bytes = got; break; }
          logSwallowed("env_windows.archive_digest_mismatch", new Error(`'${archive.id}' downloaded but its checksum does not match the recipe${attempt === 0 ? "; downloading it once more" : ""}`), {}, attempt === 0 ? "WARN" : "ERROR");
        } catch (error) { logSwallowed("env_windows.archive_fetch_failed", error, { archive: archive.id }, "ERROR"); return fail("BUILD_FAILED", "ARCHIVE_FETCH_FAILED", dockerErrorDetail(error)); }
      }
      if (!bytes) return fail("BUILD_FAILED", "ARTIFACT_DIGEST_MISMATCH");
      try { guardedWriteFile("env_windows.archive_write", destPath, bytes); diagnostic({ event: "docker.windows.archive.written", id: archive.id, path: destPath, bytes: bytes.byteLength, digest: archive.digest, elapsed_ms: systemClockNowMs() - archiveStarted }); } catch (error) { diagnostic({ event: "docker.windows.archive.write_failed", id: archive.id, path: destPath, error: dockerErrorDetail(error) }); return fail("BUILD_FAILED", "CACHE_ROOT_INVALID", dockerErrorDetail(error)); }
    }
    else diagnostic({ event: "docker.windows.archive.ready", id: archive.id, path: destPath, bytes: bytes.byteLength, digest: archive.digest, elapsed_ms: systemClockNowMs() - archiveStarted, source: "verified cache or verified download" });
  }

  const dockerfile = renderWindowsEnvironmentDockerfile(recipe);
  try {
    guardedWriteFile("env_windows.dockerfile_write", join(contextDir, "Dockerfile"), dockerfile, "utf8");
    guardedWriteFile("env_windows.recipe_write", join(contextDir, "recipe.json"), `${JSON.stringify(recipe, null, 2)}\n`, "utf8");
  } catch (error) { return fail("BUILD_FAILED", "CACHE_ROOT_INVALID", dockerErrorDetail(error)); }

  const contextSnapshot = readdirSync(contextDir, { recursive: true }).map((p) => {
    const path = String(p).replace(/\\/g, "/");
    const full = join(contextDir, String(p));
    try { return { path, kind: "file", bytes: statSync(full).size, sha256: createHash("sha256").update(readFileSync(full)).digest("hex") }; }
    catch (e) { return { path, kind: "unreadable", error: e instanceof Error ? e.message : String(e) }; }
  }).sort((a, b) => a.path.localeCompare(b.path));
  diagnostic({ event: "docker.windows.build.context_ready", context: contextDir, context_snapshot: contextSnapshot, dockerfile: readFileSync(join(contextDir, "Dockerfile"), "utf8"), dockerfile_sha256: createHash("sha256").update(readFileSync(join(contextDir, "Dockerfile"))).digest("hex"), install_requirements: recipe.ecosystems });

  try {
    await runDocker("image-build", [
      "build",
      "--pull=false",
      "--network=none",
      "--platform=windows/amd64",
      // An older Windows 10 host can only run the ltsc2019 base inside a Hyper-V utility VM; the build steps run there too.
      "--isolation=hyperv",
      "--file",
      join(contextDir, "Dockerfile"),
      "--tag",
      imageTag,
      contextDir,
    ]);
    const inspected = JSON.parse((await runDocker("image-inspect", ["image", "inspect", "--format", "{{json .}}", imageTag])).stdout) as { Id?: string; Os?: string; Architecture?: string };
    const imageDigest = typeof inspected.Id === "string" ? inspected.Id : null;
    diagnostic({ event: "docker.windows.image_inspected", image_tag: imageTag, image_digest: imageDigest, os: inspected.Os, architecture: inspected.Architecture, expected_os: "windows", expected_architecture: "amd64" });
    if (!imageDigest || inspected.Os !== "windows" || inspected.Architecture !== "amd64") return fail("BUILD_FAILED", "IMAGE_PLATFORM_INVALID");

    const probes: WindowsEnvironmentBuildResult["probes"] = [];
    const sdkVersion = recipe.ecosystems[0]?.sdkVersion ?? "8.0.426";
    const dotnetOut = (await runDocker("probe-dotnet-sdk", ["run", "--rm", "--isolation=hyperv", "--network=none", "--user", "ContainerUser", imageDigest, "dotnet", "--version"])).stdout.trim();
    probes.push({ component: "dotnet-sdk", expected: sdkVersion, actual: dotnetOut, status: dotnetOut === sdkVersion ? "PASS" : "FAIL" });
    const cppEco = recipe.ecosystems.find((e) => e.name === "cpp" && e.cmakeVersion);
    if (cppEco?.cmakeVersion) {
      const cmakeOut = (await runDocker("probe-cmake", ["run", "--rm", "--isolation=hyperv", "--network=none", "--user", "ContainerUser", imageDigest, "C:/opt/cmake/bin/cmake.exe", "--version"])).stdout.trim();
      const cmakeActual = /cmake version (\d+\.\d+\.\d+)/i.exec(cmakeOut)?.[1] ?? null;
      probes.push({ component: "cmake", expected: cppEco.cmakeVersion, actual: cmakeActual, status: cmakeActual === cppEco.cmakeVersion ? "PASS" : "FAIL" });
    }
    const nodeEco = recipe.ecosystems.find((e) => e.name === "node" && e.nodeVersion);
    if (nodeEco?.nodeVersion) {
      const nodeOut = (await runDocker("probe-node", ["run", "--rm", "--isolation=hyperv", "--network=none", "--user", "ContainerUser", imageDigest, "C:/opt/node/node.exe", "--version"])).stdout.trim();
      const expected = `v${nodeEco.nodeVersion}`;
      probes.push({ component: "node", expected, actual: nodeOut, status: nodeOut === expected ? "PASS" : "FAIL" });
    }
    const pyEco = recipe.ecosystems.find((e) => e.name === "python" && e.pythonVersion);
    if (pyEco?.pythonVersion) {
      const pyOut = (await runDocker("probe-python", ["run", "--rm", "--isolation=hyperv", "--network=none", "--user", "ContainerUser", imageDigest, PYTHON_WINDOWS_EXE, "--version"])).stdout.trim();
      const expected = `Python ${pyEco.pythonVersion}`;
      probes.push({ component: "python", expected, actual: pyOut, status: pyOut === expected ? "PASS" : "FAIL" });
    }
    if (probes.some((p) => p.status !== "PASS")) {
      diagnostic({ event: "docker.windows.requirement_probes", image: imageDigest, os: inspected.Os, architecture: inspected.Architecture, probes });
      return {
        schema: "cdas.env_windows_build_result.v1",
        status: "BUILD_FAILED",
        recipe_hash: recipeHash,
        image_tag: imageTag,
        image_digest: imageDigest,
        platform: "windows/amd64",
        isolation: "hyperv",
        base_image: recipe.baseImage.reference,
        probes,
        failure_code: "IMAGE_PROBE_FAILED",
        failure_detail: null,
      };
    }
    diagnostic({ event: "docker.windows.image_validated", image: imageDigest, os: inspected.Os, architecture: inspected.Architecture, probes });
    return {
      schema: "cdas.env_windows_build_result.v1",
      status: "IMAGE_VALIDATED",
      recipe_hash: recipeHash,
      image_tag: imageTag,
      image_digest: imageDigest,
      platform: "windows/amd64",
      isolation: "hyperv",
      base_image: recipe.baseImage.reference,
      probes,
      failure_code: null,
      failure_detail: null,
    };
  } catch (error) { diagnostic({ event: "docker.windows.build_failed", code: "DOCKER_BUILD_FAILED", detail: dockerErrorDetail(error) }); logSwallowed("env_windows.fail_failed_2", error);
    return fail("BUILD_FAILED", "DOCKER_BUILD_FAILED", dockerErrorDetail(error));
  }
}
