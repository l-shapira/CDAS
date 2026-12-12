import { randomUUID } from "node:crypto";
import { systemClock } from "@cdas/core";
import { mkdirSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import {
  buildWindowsEnvironmentImage, discoverDocker, dockerCliWithContext, dockerExec, fetchWindowsNugetPackages, mintWindowsLocalReviewPermit, planWindowsEnvironmentRecipe, probeWindowsContainment, runInWindowsSandbox, stageWindowsNugetFeed,
  DEFAULT_SANDBOX, DEFAULT_WINDOWS_SANDBOX, PYTHON_WINDOWS_EXE, closestPythonWindowsBuild, downloadListText, formatBytes, SKIP_HINT, windowsImageUnpackedBytes, type DownloadItem, type EnvResolution, type RecipePackageArtifact, type SandboxResult, type WindowsContainmentProbeResult, type WindowsEnvironmentBuildResult, type WindowsEnvironmentRecipe, type WindowsNugetFetchResult, type WindowsRunSpec,
} from "@cdas/runner";
import { logEvent } from "./run-log.js";
import { createDedeExecution } from "./dede-execution.js";
import { currentDedeReview } from "./dede.js";

export const WINDOWS_BASE_IMAGE_ID = "windows-base-image";
export const NUGET_PACKAGES_ID = "nuget-packages";

/**
 * Stage 10.11: the Windows part of a review. A Windows-targeted project (net8.0-windows, WPF/WinForms, Win32 CMake) runs in a
 * Windows container only when Docker is already in Windows mode and the host can run the Windows images. CDAS never switches
 * Docker's mode: when it cannot run the Windows part it says why in plain words and the review continues from source.
 */

export interface WindowsCommand { executable: string; args: string[]; text: string; scope?: import("./environment-execution.js").Stage15CommandScope }
export interface WindowsWorkspace { dir: string; manifest_sha256: string; destroy: () => void }
export interface WindowsPartInput {
  action: "build" | "test";
  /** Only the Windows-targeted units. */
  resolution: EnvResolution;
  commands: WindowsCommand[];
  dede?: Pick<Parameters<typeof createDedeExecution>[0], "profile" | "root" | "deny" | "overlays" | "selections" | "exclusions" | "generated" | "provenance">;
  cacheRoot: string;
  /** The user already approved running (authorize, all_local_reviews or CDAS_LOCAL_REVIEW). */
  runApproved: boolean;
  /** MCP request cancellation is forwarded to Docker-backed environment work. */
  signal?: AbortSignal;
  /** Shared Stage 15 deadline in epoch ms for Windows image builds and commands. */
  deadlineMs?: number;
  downloads: "registry_only" | "ask_each_time" | "never";
  approveDownload: boolean;
  /** Download ids the user opted out of (`windows-base-image`, `nuget-packages`). */
  skipDownloads?: readonly string[] | undefined;
  /** Locked NuGet packages of the Windows projects; fetched on the host and restored offline inside the container. */
  nugetPackages?: RecipePackageArtifact[];
  /** Copies the Node packages the user installed themselves into the workspace. Set only when every Node lock passed the match check. */
  stageUserNode?: ((workspaceDir: string) => void) | undefined;
  /** Writes the CDAS-generated test harness (.cdas-test-harness.cjs) into the workspace, as the Linux part does. */
  stageHarness?: ((workspaceDir: string) => void) | undefined;
  makeWorkspace: () => WindowsWorkspace;
}
export interface WindowsHooks {
  probe: (signal?: AbortSignal) => Promise<WindowsContainmentProbeResult> | WindowsContainmentProbeResult;
  findImage: (tag: string, dockerContext?: string) => Promise<string | null>;
  build: (recipe: WindowsEnvironmentRecipe, recipeHash: string, cacheRoot: string, signal?: AbortSignal, deadlineMs?: number) => Promise<WindowsEnvironmentBuildResult>;
  run: (spec: WindowsRunSpec) => Promise<SandboxResult>;
  fetchNuget?: (packages: RecipePackageArtifact[], cacheDir: string) => Promise<WindowsNugetFetchResult>;
  stageNuget?: (workspaceDir: string, cacheDir: string, packages: RecipePackageArtifact[]) => number;
}
export type WindowsPartStatus = "EXECUTED" | "EXECUTION_FAILED" | "AWAITING_APPROVAL" | "NOT_APPLICABLE" | "BLOCKED";
export interface WindowsPartResult {
  status: WindowsPartStatus;
  reasons: string[];
  recipe_hash: string | null;
  image_digest: string | null;
  commands: Array<{ command: string; purpose?: NonNullable<WindowsCommand["scope"]>["purpose"]; outcome: string; exit_code: number | null; stdout: string; stderr: string; reasons: string[] }>;
  notes: string[];
  environment_specification?: { initial: string; final: string };
  runtime_versions?: readonly string[];
  runtime_records?: readonly { tool: string; version: string }[];
}

export const WINDOWS_TIMEOUT_MS = 20 * 60 * 1000;
export const WINDOWS_OUTPUT_BYTES = 1024 * 1024;

export const defaultWindowsHooks: WindowsHooks = {
  probe: (signal) => probeWindowsContainment(undefined, signal),
  findImage: async (tag, dockerContext) => {
    const r = await dockerExec(dockerCliWithContext(discoverDocker(), dockerContext), ["image", "inspect", tag, "--format", "{{.Id}}"], 20_000);
    return r.ok && r.stdout.trim() ? r.stdout.trim() : null;
  },
  build: (recipe, hash, cacheRoot, signal, deadlineMs) => buildWindowsEnvironmentImage(recipe, hash, cacheRoot, undefined, signal, deadlineMs),
  run: (spec) => runInWindowsSandbox(spec),
  fetchNuget: (packages, cacheDir) => fetchWindowsNugetPackages(packages, cacheDir),
  stageNuget: (workspaceDir, cacheDir, packages) => stageWindowsNugetFeed(workspaceDir, cacheDir, packages),
};

/**
 * Units that need Windows to build or run.
 *
 * Node is OS-agnostic, so a plain Node project is never flagged "Windows-targeted" by resolution. But when the
 * Docker daemon is already in Windows-containers mode (checked by the caller, which passes `daemonIsWindows`),
 * the Linux Node base image cannot be pulled at all, so a pure-Node project (no literally Windows-targeted or
 * mixed unit) runs through the Windows Node image instead of failing with BASE_IMAGE_FETCH_FAILED.
 */
export function windowsUnits(resolution: EnvResolution, daemonIsWindows = false): EnvResolution["units"] {
  const targeted = resolution.units.filter((u) => u.status === "UNSUPPORTED_PLATFORM" && u.limitations.some((l) => l.includes("Windows")));
  if (targeted.length || !daemonIsWindows) return targeted;
  // Resolution can carry a phantom "(inferred)" unit (no commands, no lockfiles) from a loose-file guess with nothing to
  // actually run. Such a unit never contributes a build/test step, so it must not veto the all-Node check below.
  const substantial = (u: EnvResolution["units"][number]): boolean =>
    u.commands.build.length > 0 || u.commands.test.length > 0 || u.dependencies.lockfiles.length > 0;
  // Python units carry no commands of their own (CDAS generates their harness), so a Python project with a project file counts as
  // substantial. Loose Python scripts count only when nothing else here is runnable; beside a Node project they stay a Linux set.
  const counts = (u: EnvResolution["units"][number]): boolean =>
    u.status !== "UNSUPPORTED_PLATFORM" && (substantial(u) || (u.ecosystem === "python" && !u.id.endsWith(":(inferred)")));
  let runnable = resolution.units.filter(counts);
  if (!runnable.length) runnable = resolution.units.filter((u) => u.status !== "UNSUPPORTED_PLATFORM" && u.ecosystem === "python");
  return runnable.length && runnable.every(runsInWindowsContainer) ? runnable : targeted;
}

/** Avoid probing Windows-container support for projects with no route that could use it. */
export function shouldProbeWindowsContainment(resolution: EnvResolution): boolean {
  return windowsUnits(resolution, false).length > 0 || windowsUnits(resolution, true).length > 0;
}

/**
 * Python carries the same rule as Node: it is OS-agnostic, and in Windows mode it runs with an exact or closest available
 * Windows runtime (see runner/src/python-windows.ts).
 */
function runsInWindowsContainer(u: EnvResolution["units"][number]): boolean {
  if (u.ecosystem === "node") return true;
  if (u.ecosystem !== "python") return false;
  const py = u.components.find((c) => c.name === "python");
  return py?.status === "RESOLVED" && closestPythonWindowsBuild(py.version) !== undefined;
}

/** Shown whenever one project has both a Windows set and a Linux set. Says what was found in each and asks whether each set is meant for one OS only. */
export function mixedPlatformQuestion(win: EnvResolution["units"], linux: EnvResolution["units"]): string {
  const side = (units: EnvResolution["units"]): string => units.map((u) => `${u.id} (${u.ecosystem}${u.id.endsWith(":(inferred)") ? ", guessed from loose files, no project file" : ""})`).join(", ");
  const why = win.map((u) => u.limitations.find((l) => l.includes("Windows"))).find((l) => l) ?? "it targets Windows";
  return `CDAS could not tell which OS this project is meant for. Windows set: ${side(win)}; found because ${why.replace(/\.$/, "")}. Linux set: ${side(linux)}. Is each set meant to be tested in only one OS (the Windows set only on Windows, the Linux set only on Linux)? CDAS cannot run a Windows set on Linux or a Linux set on Windows, so a set answered "no" is left out of the run and still reviewed as source. With no answer, CDAS runs each set only in its own OS and does not guess.`;
}

/** One side of a mixed project, as shown to the user. */
export interface PlatformSet { os: "windows" | "linux"; units: string[]; found: string }
/** The answer to the mixed-project question: true means "this set is meant for its own OS only", false means "leave it out of this run". */
export type PlatformScope = { windows: boolean; linux: boolean };
/** Posts the mixed-project question to the user (an MCP elicitation). Resolves null when the user cannot be asked or does not answer. */
export type AskPlatformScope = (sets: PlatformSet[], message: string) => Promise<PlatformScope | null>;

export function mixedPlatformSets(win: EnvResolution["units"], linux: EnvResolution["units"]): PlatformSet[] {
  const found = (units: EnvResolution["units"]): string => units.map((u) => `${u.id}${u.id.endsWith(":(inferred)") ? " (guessed from loose files, no project file)" : ""}`).join(", ");
  const why = win.map((u) => u.limitations.find((l) => l.startsWith("Windows is used because"))).find((l) => l) ?? "its project file targets Windows";
  return [
    { os: "windows", units: win.map((u) => u.id), found: `${found(win)}; ${why.replace(/\.$/, "")}` },
    { os: "linux", units: linux.map((u) => u.id), found: found(linux) },
  ];
}

/** Shown after the Linux part has run, when a Windows part is left. CDAS does not switch Docker and does not wait. */
export function windowsSwitchQuestion(count: number): string {
  return `The Linux part is done. This project also has a Windows part (${count} project${count === 1 ? "" : "s"}). To run it, switch Docker to Windows containers (right-click the Docker icon and choose Switch to Windows containers; Windows 10 version 1809 or newer is needed), then ask CDAS to run it again. CDAS does not switch Docker itself. The review so far is complete without the Windows part.`;
}

/** Shown when Docker is in Windows mode, so the Linux parts could not run. */
export function linuxSwitchQuestion(): string {
  return "Docker is in Windows containers mode, so the Linux parts of this project were not run. To run them, switch Docker back to Linux containers (right-click the Docker icon and choose Switch to Linux containers), then ask CDAS to run it again.";
}

const lastPlain = (reasons: string[]): string => reasons[reasons.length - 1] ?? "Windows containers are not available.";

// Container entrypoints are launched without a shell: npm is npm.cmd, which CreateProcess cannot resolve by bare name,
// and the image's configured PATH does not include C:\opt\node, so Node tools are addressed by absolute path.
const WINDOWS_NODE_TOOLS: Readonly<Record<string, string>> = { npm: "C:/opt/node/npm.cmd", node: "C:/opt/node/node.exe", python3: PYTHON_WINDOWS_EXE, python: PYTHON_WINDOWS_EXE };
const windowsExecutable = (name: string): string => WINDOWS_NODE_TOOLS[name] ?? name;

/** The plain-language sentence from a probe that is not AVAILABLE (the mode message or the host-too-old message). */
export function lastWindowsReason(probe: WindowsContainmentProbeResult): string { return `${lastPlain(probe.reasons)}`; }

export async function runWindowsPart(input: WindowsPartInput, hooks: WindowsHooks = defaultWindowsHooks): Promise<WindowsPartResult> {
  let response: WindowsPartResult | undefined;
  const out = (status: WindowsPartStatus, reasons: string[], extra: Partial<WindowsPartResult> = {}): WindowsPartResult =>
    (response = { status, reasons, recipe_hash: null, image_digest: null, commands: [], notes: [], ...extra });

  const contained = await hooks.probe(input.signal);
  logEvent("env.windows.probe", { status: contained.status, daemon_os: contained.daemon_os ?? undefined, why: contained.status === "AVAILABLE" ? undefined : lastPlain(contained.reasons) }, contained.status === "AVAILABLE" ? "INFO" : "WARN");
  if (contained.status !== "AVAILABLE") {
    const why = lastPlain(contained.reasons);
    return out("NOT_APPLICABLE", [why], { notes: [why] });
  }
  const planned = planWindowsEnvironmentRecipe(input.resolution, { containmentProbe: contained });
  if (planned.status !== "READY_FOR_FETCH" || !planned.recipe || !planned.recipe_hash) {
    const why = `The Windows part of this project could not be planned: ${planned.reasons.join("; ") || "unknown reason"}. The review continues from source.`;
    return out("NOT_APPLICABLE", [why], { notes: [why] });
  }
  const { recipe, recipe_hash: hash } = planned;
  const saveCommandOutput = (command: string, run: { outcome: string; exit_code: number | null; stdout: string; stderr: string; reasons: string[]; evidence?: { image?: string } }): string | undefined => {
    if (!isAbsolute(input.cacheRoot)) return undefined;
    try {
      const dir = join(input.cacheRoot, "docker-diagnostics");
      mkdirSync(dir, { recursive: true });
      const file = join(dir, `windows-container-command-${systemClock.nowIso().replace(/[:.]/g, "-")}-${randomUUID()}.json`);
      writeFileSync(file, `${JSON.stringify({ at: systemClock.nowIso(), platform: "windows/amd64", image: run.evidence?.image, recipe_hash: hash, command, outcome: run.outcome, exit_code: run.exit_code, reasons: run.reasons, stdout: run.stdout, stderr: run.stderr }, null, 2)}\n`, "utf8");
      return file;
    } catch (error) { logEvent("env.windows.command_diagnostics_failed", { command, error: error instanceof Error ? error.message : String(error) }, "WARN"); return undefined; }
  };
  const tag = `cdas-env:${hash}`;
  const planningNotes = [...planned.reasons];
  const dockerContext = contained.docker_context;
  let digest = await hooks.findImage(tag, dockerContext);
  logEvent("env.windows.plan", { recipe: hash.slice(0, 12), base: recipe.baseImage.tag, archives: recipe.archives.length, image_present: digest !== null, ...(dockerContext ? { docker_context: dockerContext } : {}) });
  const nuget = input.nugetPackages ?? [];
  const skip = input.skipDownloads ?? [];
  // Everything this Windows part will download, as one list the user can opt out of item by item.
  const items: DownloadItem[] = [];
  if (digest === null) items.push({ id: WINDOWS_BASE_IMAGE_ID, label: "Windows .NET SDK image", files: [recipe.baseImage.tag, ...recipe.archives.map((a) => a.id)], bytes: windowsImageUnpackedBytes(recipe.baseImage.reference), unpacked: true, host: "mcr.microsoft.com" });
  if (nuget.length) items.push({ id: NUGET_PACKAGES_ID, label: "locked NuGet packages", files: [...new Set(nuget.map((p) => `${p.name} ${p.version}`))], bytes: null, host: "api.nuget.org" });
  const skippedItems = items.filter((i) => skip.includes(i.id));
  if (skippedItems.length) {
    const why = `You chose to skip the download of ${skippedItems.map((i) => `${i.label} (${i.id})`).join(" and ")}, which the Windows part needs, so the Windows part was not built or run. It is still reviewed as source.`;
    return out("NOT_APPLICABLE", [why], { recipe_hash: hash, ...(digest ? { image_digest: digest } : {}), notes: [...planningNotes, why] });
  }
  if (items.length && input.downloads === "never") {
    const why = `The Windows part needs to download ${items.map((i) => i.label).join(" and ")}, and your downloads setting is never, so it was not built. The review continues from source.`;
    return out("NOT_APPLICABLE", [why], { recipe_hash: hash, ...(digest ? { image_digest: digest } : {}), notes: [...planningNotes, why] });
  }
  if (items.length && input.downloads === "ask_each_time" && !input.approveDownload) {
    return out("AWAITING_APPROVAL", [`Permission Required: to run the Windows part CDAS needs these downloads. They are fetched on the host, never inside the container.\n${downloadListText(items)}\nReply 'Approve' to allow them. [Parameter: {"approve_download": true}] ${SKIP_HINT}`], { recipe_hash: hash, ...(digest ? { image_digest: digest } : {}), notes: planningNotes });
  }
  if (digest === null) {
    const built = await hooks.build(recipe, hash, input.cacheRoot, input.signal, input.deadlineMs);
    logEvent("env.windows.build", { status: built.status, failure_code: built.failure_code ?? undefined, failure_detail: built.failure_detail ?? undefined }, built.status === "IMAGE_VALIDATED" ? "INFO" : "WARN");
    if (built.status !== "IMAGE_VALIDATED" || !built.image_digest) {
      const reason = built.failure_code ?? "the Windows environment image could not be built";
      const withDetail = built.failure_detail ? `${reason}: ${built.failure_detail}` : reason;
      return out("BLOCKED", [withDetail], { recipe_hash: hash, notes: planningNotes });
    }
    digest = built.image_digest;
  }
  if (!input.runApproved) {
    return out("AWAITING_APPROVAL", ["Permission Required: Building or testing the Windows part of this project requires user authorization. All commands run in an isolated Windows container with network access disabled (--network=none). Reply 'Approve' or 'Proceed' to authorize container execution. [Parameter: {\"authorize\": true}]"], { recipe_hash: hash, image_digest: digest, notes: planningNotes });
  }
  const nugetCache = join(input.cacheRoot, "windows-nuget");
  const notes: string[] = [...planningNotes];
  if (nuget.length) {
    const got = await (hooks.fetchNuget ?? defaultWindowsHooks.fetchNuget!)(nuget, nugetCache);
    logEvent("env.windows.nuget", { packages: nuget.length, fetched: got.fetched, reused: got.reused, status: got.status }, got.status === "FETCHED" ? "INFO" : "WARN");
    if (got.status !== "FETCHED") return out("BLOCKED", [`The NuGet packages for the Windows part could not be fetched: ${got.reasons.join("; ")}`], { recipe_hash: hash, image_digest: digest });
    notes.push(`The Windows part restored ${nuget.length} NuGet packages from a CDAS offline feed. ${got.fetched} were downloaded on the host from api.nuget.org (${formatBytes(got.bytes ?? 0)}) and ${got.reused} were already cached; each matched its SHA-512 from the lock file. The container itself had no network.`);
    notes.push("NuGet certificate revocation checks use offline cached information in the network-disabled container; fresh revocation status was not obtained. Locked package SHA-512 verification remains required.");
  }
  const permit = mintWindowsLocalReviewPermit(tag, hash, digest, recipe.baseImage.reference, recipe.ecosystems.map((e) => ({
    language: e.name,
    requirements: [
      { component: "sdk", version: e.sdkVersion, install_method: "pinned Windows base image" },
      ...(e.cmakeVersion ? [{ component: "cmake", version: e.cmakeVersion, install_method: "verified offline archive" }] : []),
      ...(e.nodeVersion ? [{ component: "node", version: e.nodeVersion, install_method: "verified offline archive" }] : []),
      ...(e.pythonVersion ? [{ component: "python", version: e.pythonVersion, install_method: "verified offline archive" }] : []),
    ], package_managers: [], package_count: 0,
  })));
  const workspace = input.makeWorkspace();
  let execution: Awaited<ReturnType<typeof createDedeExecution>> | undefined;
  const outcomes: WindowsPartResult["commands"] = [];
  try {
    if (nuget.length) (hooks.stageNuget ?? defaultWindowsHooks.stageNuget!)(workspace.dir, nugetCache, nuget);
    if (input.stageUserNode) {
      try { input.stageUserNode(workspace.dir); } catch (error) {
        logEvent("env.installed_packages", { ecosystem: "node", platform: "windows", decision: "stage_failed", reason: (error as Error).message }, "WARN");
        return out("NOT_APPLICABLE", [`${(error as Error).message}. Nothing was run for the Windows part; the review continues from source.`], { recipe_hash: hash, image_digest: digest, notes: [(error as Error).message] });
      }
    }
    if (input.stageHarness) {
      try { input.stageHarness(workspace.dir); } catch (error) {
        logEvent("env.windows.harness", { status: "stage_failed", reason: (error as Error).message }, "WARN");
        return out("NOT_APPLICABLE", [`The CDAS test harness could not be written: ${(error as Error).message}. Nothing was run for the Windows part; the review continues from source.`], { recipe_hash: hash, image_digest: digest, notes: [(error as Error).message] });
      }
      logEvent("env.windows.harness", { status: "written" });
    }
    // Signed packages otherwise trigger online revocation checks even with a
    // local feed. NuGet's offline mode retains cached checks and cannot claim
    // fresh revocation status; host SHA-512 checks remain independent.
    const env = { CI: "true", DOTNET_CLI_UI_LANGUAGE: "en-US", DOTNET_CLI_TELEMETRY_OPTOUT: "1", DOTNET_NOLOGO: "1", DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1", DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1", EnableWindowsTargeting: "true", NUGET_CERT_REVOCATION_MODE: "offline", NUGET_PACKAGES: "C:\\work\\.nuget\\packages" };
    // Restore is an explicit exported prerequisite, so the validated plan covers
    // every command that can execute in the production Windows workload.
    const hasGeneratedNugetLock = (input.dede?.generated ?? []).some((p) => p.endsWith("packages.lock.json"));
    const commands = input.dede ? input.commands.flatMap(c => {
      if (c.executable !== "dotnet" || !["build", "test"].includes(c.args[0]!)) return [c];
      const proj = c.args[1] && !c.args[1].startsWith("-") ? [c.args[1]] : [];
      const args = nuget.length
        ? ["restore", ...proj, "--source", "C:\\work\\.nuget\\feed", "--packages", "C:\\work\\.nuget\\packages", ...(hasGeneratedNugetLock ? [] : ["--locked-mode"])]
        : ["restore", ...proj];
      return [{ ...c, args, text: `dotnet ${args.join(" ")}`, ...(c.scope ? { scope: { ...c.scope, purpose: "install" as const } } : {}) }, c.args.includes("--no-restore") ? c : { ...c, args: [...c.args, "--no-restore"], text: `${c.text} --no-restore` }];
    }) : input.commands;
    const winSandboxConfig = { ...DEFAULT_WINDOWS_SANDBOX, image: tag, ...(dockerContext ? { dockerContext } : {}) };
    const sandbox = { signal: input.signal, config: { ...DEFAULT_SANDBOX, ...winSandboxConfig, network: "none" as const }, environmentPermit: permit,
      workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256, env, timeoutMs: WINDOWS_TIMEOUT_MS, maxOutputBytes: WINDOWS_OUTPUT_BYTES };
    if (input.dede) execution = await createDedeExecution({ ...input.dede, storage: currentDedeReview()?.storage ?? input.cacheRoot, commands, action: input.action, sandbox, provisioning: recipe,
      adapter: { os: "windows", run: (spec, cwd) => hooks.run({ ...spec, environmentPermit: permit, config: { image: spec.config.image, memory_mb: spec.config.memory_mb, cpus: spec.config.cpus, ...(dockerContext ? { dockerContext } : {}) }, cwd, argv: [windowsExecutable(spec.argv[0]!), ...spec.argv.slice(1)] }) } });
    for (const [index, c] of commands.entries()) {
      let t = Date.parse(systemClock.nowIso());
      if (!execution && nuget.length && c.executable === "dotnet" && (c.args[0] === "build" || c.args[0] === "test")) {
        const proj = c.args[1] && !c.args[1].startsWith("-") ? [c.args[1]] : [];
        const restoreArgs = ["restore", ...proj, "--source", "C:\\work\\.nuget\\feed", "--packages", "C:\\work\\.nuget\\packages"];
        const text = `dotnet ${restoreArgs.join(" ")}`;
        const restore = await hooks.run({ signal: input.signal, config: winSandboxConfig, environmentPermit: permit, purpose: `restore locked Windows dependencies before ${c.text}`, workspaceDir: workspace.dir, workspaceWritable: true,
          workspaceManifestSha256: workspace.manifest_sha256, argv: ["dotnet", ...restoreArgs], env, timeoutMs: WINDOWS_TIMEOUT_MS, maxOutputBytes: WINDOWS_OUTPUT_BYTES });
        const diagnosticsFile = saveCommandOutput(text, restore);
        logEvent("env.windows.run", { command: text, purpose: "restore locked dependencies", image: tag, os: "windows", architecture: "amd64", outcome: restore.outcome, exit: restore.exit_code ?? undefined, ms: Date.parse(systemClock.nowIso()) - t, diagnostics_file: diagnosticsFile, stderr_tail: restore.stderr.slice(-400) || undefined }, restore.outcome === "EXITED" && restore.exit_code === 0 ? "INFO" : "WARN");
        outcomes.push({ command: text, outcome: restore.outcome, exit_code: restore.exit_code, stdout: restore.stdout, stderr: restore.stderr, reasons: restore.reasons });
        if (restore.outcome !== "EXITED" || restore.exit_code !== 0) break;
        t = Date.parse(systemClock.nowIso());
      }
      const run = execution ? await execution.execute(index, sandbox) : await hooks.run({ signal: input.signal, config: winSandboxConfig, environmentPermit: permit, purpose: `${input.action} Windows project command: ${c.text}`, workspaceDir: workspace.dir, workspaceWritable: true,
        workspaceManifestSha256: workspace.manifest_sha256, argv: [windowsExecutable(c.executable), ...c.args], env, timeoutMs: WINDOWS_TIMEOUT_MS, maxOutputBytes: WINDOWS_OUTPUT_BYTES });
      const diagnosticsFile = saveCommandOutput(c.text, run);
      logEvent("env.windows.run", { command: c.text, purpose: input.action, image: tag, os: "windows", architecture: "amd64", outcome: run.outcome, exit: run.exit_code ?? undefined, ms: Date.parse(systemClock.nowIso()) - t, diagnostics_file: diagnosticsFile, stderr_tail: run.stderr.slice(-400) || undefined }, run.outcome === "EXITED" && run.exit_code === 0 ? "INFO" : "WARN");
      outcomes.push({ command: c.text, ...(c.scope ? { purpose: c.scope.purpose } : {}), outcome: run.outcome, exit_code: run.exit_code, stdout: run.stdout, stderr: run.stderr, reasons: run.reasons });
      if (run.outcome !== "EXITED" || run.exit_code !== 0) break;
    }
    const passed = outcomes.length === commands.length && outcomes.every((o) => o.outcome === "EXITED" && o.exit_code === 0);
    const final = await execution?.finish();
    return out(passed ? "EXECUTED" : "EXECUTION_FAILED", passed ? [] : ["one or more approved Windows container commands failed or did not complete"], { recipe_hash: hash, image_digest: digest, commands: outcomes, notes,
      ...(execution && final ? { environment_specification: { initial: execution.initialExport.path, final: final.path }, runtime_versions: execution.runtimeVersions, runtime_records: execution.runtimeRecords } : {}) });
  } catch (error) {
    if (!execution) throw error;
    const final = await execution.finish();
    return out("EXECUTION_FAILED", [error instanceof Error ? error.message : String(error)], { recipe_hash: hash, image_digest: digest, commands: outcomes, notes,
      environment_specification: { initial: execution.initialExport.path, final: final.path }, runtime_versions: execution.runtimeVersions, runtime_records: execution.runtimeRecords });
  } finally {
    try { workspace.destroy(); } catch (error) {
      const reason = `Windows workspace cleanup could not be verified: ${error instanceof Error ? error.message : String(error)}`;
      logEvent("env.windows.workspace_cleanup_failed", { reason, workspace: workspace.dir }, "ERROR");
      // Keep the portable observations and original failure when a Windows bind
      // remains locked; cleanup failure must never turn into a successful run.
      if (response) { response.status = "EXECUTION_FAILED"; response.reasons.push(reason); }
    }
  }
}
