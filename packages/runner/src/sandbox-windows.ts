import { sha256Hex, hashJson, defaultLogger, logSwallowed } from "@cdas/core";
import { win32 as winPath } from "node:path";
import { discoverDocker, dockerCliWithContext, dockerExec, dockerStream, type DockerCli } from "./docker.js";
import { getApprovedEnvironmentExecution } from "./env-approval.js";
import { probeWindowsContainment, type WindowsContainmentProbeResult } from "./env-windows.js";
import { containerName, removeVerified, SANDBOX_CEILINGS, SANDBOX_UNAVAILABLE, type SandboxResult } from "./sandbox.js";

/**
 * Windows container backend (Stage 10.11). Same rules as the Linux sandbox: nothing runs unless the daemon, the approved
 * image and the limits check out, every run is --network=none, the container is removed and removal is verified, and there
 * is no host fallback. CDAS never switches Docker's mode: when Docker is not in Windows mode (or the host is too old) the
 * result is SANDBOX_UNAVAILABLE with the plain-language reason, and the caller carries on from source.
 *
 * Windows containers have no read-only root, tmpfs, capability or pids controls, so the contract is Hyper-V isolation,
 * a non-administrator user, no network, memory and CPU caps, and a workspace bind mount at C:\work.
 */

export interface WindowsSandboxConfig {
  /** The approved environment image tag (it must be the image named by the execution permit). */
  image: string;
  memory_mb: number;
  cpus: number;
  dockerBin?: string;
  /** Optional non-default Docker context (e.g. desktop-windows) hosting the Windows daemon. */
  dockerContext?: string;
}

export const DEFAULT_WINDOWS_SANDBOX: Omit<WindowsSandboxConfig, "image"> = { memory_mb: 2048, cpus: 2 };
export const WINDOWS_WORKDIR = "C:\\work";
const CREATE_TIMEOUT_MS = 300_000;
// Windows Hyper-V container startup routinely exceeds short reviewed-command timeouts. Mount access is a
// preflight prerequisite, so give the tiny probe a bounded cold-start window independent of workload budget.
// Real Hyper-V cold startup exceeded 60 s during acceptance. Keep preflight
// bounded independently from the project's command timeout.
const ACCESS_PROBE_TIMEOUT_MS = 180_000;

export interface WindowsRunSpec {
  config: WindowsSandboxConfig;
  /** In-process permit returned by a successful approval. Required: Windows runs are never unapproved. */
  environmentPermit: object;
  /** Absolute host path of the ephemeral workspace copy. */
  workspaceDir: string;
  workspaceWritable?: boolean;
  workspaceManifestSha256: string;
  /** Executable inside the image (for example "dotnet") and its arguments. */
  argv: readonly string[];
  /** Bound, workspace-relative POSIX path from the portable command. */
  cwd?: string;
  purpose?: string;
  env: Readonly<Record<string, string>>;
  signal?: AbortSignal | undefined;
  timeoutMs: number;
  maxOutputBytes: number;
}

export interface WindowsRunOptions {
  cli?: DockerCli;
  /** Replaceable for tests; defaults to the real Docker probe. */
  probe?: () => WindowsContainmentProbeResult | Promise<WindowsContainmentProbeResult>;
}

export function validateWindowsConfig(c: WindowsSandboxConfig): string[] {
  const r: string[] = [];
  if (!/^cdas-env:[A-Za-z0-9][A-Za-z0-9._-]*$/.test(c.image)) r.push(`image must be a CDAS environment image (cdas-env:...), got ${JSON.stringify(c.image)}`);
  if (!(c.memory_mb >= 512 && c.memory_mb <= SANDBOX_CEILINGS.memory_mb)) r.push(`memory_mb out of range 512..${SANDBOX_CEILINGS.memory_mb}`);
  if (!(c.cpus > 0 && c.cpus <= SANDBOX_CEILINGS.cpus)) r.push(`cpus out of range (0,${SANDBOX_CEILINGS.cpus}]`);
  return r;
}

/** Every argument of `docker create` for a Windows run. Exported so tests can check the exact contract. */
export function windowsCreateArgs(c: WindowsSandboxConfig, name: string, label: string, spec: Pick<WindowsRunSpec, "workspaceDir" | "workspaceWritable" | "env" | "argv" | "cwd">): string[] {
  if (spec.cwd && spec.cwd !== "." && (!/^[^\\:<>"|?*\x00-\x1f]+$/.test(spec.cwd) || spec.cwd.startsWith("/") || spec.cwd.split("/").some(p => !p || /[. ]$/.test(p) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p)))) throw new Error("Invalid Windows workspace-relative cwd");
  const envArgs = Object.keys(spec.env).sort().flatMap((k) => ["--env", `${k}=${spec.env[k]!}`]);
  return ["create", "--name", name, "--label", `cdas.run=${label}`, "--label", `cdas.owner_pid=${process.pid}`, "--pull", "never", "--isolation", "hyperv", "--network", "none",
    "--memory", `${c.memory_mb}m`, "--cpus", String(c.cpus), "--user", "ContainerUser",
    "-v", `${spec.workspaceDir}:${WINDOWS_WORKDIR}:${spec.workspaceWritable ? "rw" : "ro"}`, "-w", spec.cwd && spec.cwd !== "." ? winPath.join(WINDOWS_WORKDIR, spec.cwd) : WINDOWS_WORKDIR,
    ...envArgs, "--entrypoint", spec.argv[0]!, c.image, ...spec.argv.slice(1)];
}

function sameWindowsPath(actual: unknown, expected: string): boolean {
  if (typeof actual !== "string") return false;
  return winPath.resolve(actual).replace(/[\\/]+$/, "").toLowerCase() === winPath.resolve(expected).replace(/[\\/]+$/, "").toLowerCase();
}

/** Accept exactly the declared workspace bind; Docker-managed image volumes are not host binds. */
export function verifyWindowsWorkspaceMounts(mounts: unknown, workspaceDir: string, writable: boolean): boolean {
  if (!Array.isArray(mounts)) return false;
  const binds = mounts.filter((m): m is Record<string, unknown> => typeof m === "object" && m !== null && (m as Record<string, unknown>).Type === "bind");
  if (binds.length !== 1) return false;
  const [work] = binds;
  return work !== undefined && sameWindowsPath(work.Source, workspaceDir) && sameWindowsPath(work.Destination, WINDOWS_WORKDIR) && work.RW === writable;
}

/** Verify effective Docker settings, rather than treating create arguments as evidence. */
export function verifyWindowsControls(value: unknown, spec: WindowsRunSpec): boolean {
  if (!value || typeof value !== "object") return false;
  const container = value as { HostConfig?: Record<string, unknown>; Config?: Record<string, unknown> };
  const host = container.HostConfig, config = container.Config;
  return !!host && !!config && host.Isolation === "hyperv" && host.NetworkMode === "none"
    && host.Memory === spec.config.memory_mb * 1024 * 1024
    && host.NanoCpus === spec.config.cpus * 1_000_000_000
    && config.User === "ContainerUser"
    && sameWindowsPath(config.WorkingDir, spec.cwd && spec.cwd !== "." ? winPath.join(WINDOWS_WORKDIR, spec.cwd) : WINDOWS_WORKDIR);
}

export function windowsAccessProbeCommand(writable: boolean, token: string): string {
  const marker = `CDAS_ACCESS_${token}`;
  const readCheck = "dir /a C:\\work >NUL 2>&1";
  if (!writable) return `${readCheck} && echo ${marker}`;
  const probeFile = `C:\\work\\.cdas-access-${token}.tmp`;
  // The created path is unique to this probe. Del is attempted after the write/read check, and success is emitted only
  // when enumeration, creation, read-back, and deletion all succeed as ContainerUser.
  return `${readCheck} && echo ${marker}>${probeFile} && type ${probeFile} >NUL && del /f /q ${probeFile} >NUL && echo ${marker}`;
}

const firstLine = (t: string): string => (t.split(/\r?\n/)[0] ?? "").trim();

export async function runInWindowsSandbox(spec: WindowsRunSpec, options: WindowsRunOptions = {}): Promise<SandboxResult> {
  const c = spec.config;
  let cli = options.cli ?? dockerCliWithContext(discoverDocker(c.dockerBin), c.dockerContext);
  const environment = getApprovedEnvironmentExecution(spec.environmentPermit);
  const checks: SandboxResult["evidence"]["probe"] = [];
  const evidence = (cleanup: boolean): SandboxResult["evidence"] => ({
    backend: "docker", image: c.image,
    limits: { memory_mb: c.memory_mb, cpus: c.cpus, pids: 0, tmpfs_mb: 0, timeout_ms: spec.timeoutMs, max_output_bytes: spec.maxOutputBytes },
    network: "none", user: "ContainerUser", workspace_manifest_sha256: spec.workspaceManifestSha256, probe: checks,
    argv: [...spec.argv], mounts: [],
    ...(environment ? { environment_binding: { recipe_hash: environment.recipe_hash, image_digest: environment.image_digest } } : {}),
    writable: spec.workspaceWritable ? [WINDOWS_WORKDIR] : [], env_names: Object.keys(spec.env).sort(), env_sha256: hashJson(spec.env),
    workspace_access: spec.workspaceWritable ? "read-write" : "read-only", cleanup_verified: cleanup,
  });
  const unavailable = (reasons: string[]): SandboxResult => ({ outcome: "SANDBOX_UNAVAILABLE", exit_code: null, exit_signal_hint: null, stdout: "", stderr: "", reasons, evidence: evidence(true), config_sha256: sha256Hex(JSON.stringify(evidence(true))) });

  if (!environment) return unavailable([`${SANDBOX_UNAVAILABLE}: a Windows run requires a verified execution permit`]);
  if (environment.os !== "windows") return unavailable([`${SANDBOX_UNAVAILABLE}: the execution permit must authorize Windows`]);
  const bad = validateWindowsConfig(c);
  if (bad.length) return unavailable(bad.map((b) => `${SANDBOX_UNAVAILABLE}: invalid configuration: ${b}`));
  if (c.image !== environment.image) return unavailable([`${SANDBOX_UNAVAILABLE}: the execution permit does not authorize this Windows image`]);

  const contained = await (options.probe ?? (() => probeWindowsContainment()))();
  defaultLogger.event("runner.windows_sandbox.preflight", { image: c.image, image_digest: environment.image_digest, base_image: environment.base_image, image_reason: environment.image_reason, recipe_hash: environment.recipe_hash, os: environment.os, architecture: environment.architecture, languages: environment.ecosystems.map((e) => e.language).join(","), purpose: spec.purpose ?? "Windows build/test command", argv: spec.argv.join(" ").slice(0, 350), daemon_os: contained.daemon_os, docker_context: c.dockerContext ?? contained.docker_context ?? undefined, containment: contained.status, network: "none", isolation: "hyperv", workspace_host_path: spec.workspaceDir, workspace_target: WINDOWS_WORKDIR, workspace_access: "host files bind-mounted into Windows container", workspace_mode: spec.workspaceWritable ? "read-write" : "read-only", workspace_snapshot_sha256: spec.workspaceManifestSha256, timeout_ms: spec.timeoutMs, output_limit_bytes: spec.maxOutputBytes, env_names: Object.keys(spec.env).sort(), env_values_logged: false }, contained.status === "AVAILABLE" ? "INFO" : "WARN");
  if (contained.status !== "AVAILABLE") return unavailable(contained.reasons.map((r) => `${SANDBOX_UNAVAILABLE}: ${r}`));
  if (!options.cli) cli = dockerCliWithContext(cli, c.dockerContext ?? contained.docker_context);

  const img = await dockerExec(cli, ["image", "inspect", c.image, "--format", "{{.Os}}|{{.Id}}"], 20_000);
  defaultLogger.event("runner.windows_sandbox.image_check", { image: c.image, inspect_ok: img.ok, inspect_code: img.code, timed_out: img.timedOut, output: img.stdout.trim(), stderr: img.stderr.slice(-400) || undefined, expected_os: environment.os, expected_digest: environment.image_digest }, img.ok ? "INFO" : "ERROR");
  if (!img.ok) return unavailable([`${SANDBOX_UNAVAILABLE}: image ${c.image} is not present locally (pulls are disabled at run time)`]);
  const [os, id] = img.stdout.trim().split("|");
  if (os !== "windows") return unavailable([`${SANDBOX_UNAVAILABLE}: image is ${os ?? "unknown"}, expected windows`]);
  if (id !== environment.image_digest) return unavailable([`${SANDBOX_UNAVAILABLE}: approved environment tag does not resolve to the approved immutable image ${environment.image_digest}`]);

  const name = containerName();
  const stop = async () => { await dockerExec(cli, ["kill", name], 15_000); await dockerExec(cli, ["rm", "-f", name], 15_000); };
  const made = await dockerExec(cli, windowsCreateArgs(c, name, hashJson(spec.argv).slice(0, 12), spec), CREATE_TIMEOUT_MS);
  defaultLogger.event("runner.windows_sandbox.container_created", { container: name, image: c.image, create_ok: made.ok, exit_code: made.code, timed_out: made.timedOut, timeout_ms: CREATE_TIMEOUT_MS, stderr: made.stderr.slice(-500) || undefined, host_workspace_path: spec.workspaceDir, container_workspace_path: WINDOWS_WORKDIR, workspace_mode: spec.workspaceWritable ? "rw" : "ro", workspace_manifest_sha256: spec.workspaceManifestSha256 }, made.ok ? "INFO" : "ERROR");
  let approved = made.ok;
  let refusal = "";
  if (made.ok) {
    const created = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{.Image}}", name], 20_000);
    if (!created.ok || created.stdout.trim() !== environment.image_digest) { approved = false; refusal = `container image was not the approved digest ${environment.image_digest}; it was never started`; }
    const mounts = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .Mounts}}", name], 20_000);
    if (approved) {
      try {
        const list: unknown = JSON.parse(mounts.stdout.trim());
        approved = mounts.ok && verifyWindowsWorkspaceMounts(list, spec.workspaceDir, spec.workspaceWritable === true);
      } catch (e) { logSwallowed("sandbox_windows.stop_failed", e, {}, "INFO");  approved = false; }
      if (!approved) refusal = "container workspace mount did not match the approved access mode; it was never started";
    }
    if (approved) {
      const inspected = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .}}", name], 20_000);
      let controlsOK = false;
      try { controlsOK = inspected.ok && verifyWindowsControls(JSON.parse(inspected.stdout), spec); } catch { /* malformed inspection refuses execution */ }
      checks.push({ name: "windows-effective-controls", ok: controlsOK, detail: "Inspected Hyper-V isolation, network, memory, CPU, user and working directory" });
      approved = controlsOK;
      if (!approved) refusal = "effective Windows container controls differed from the approved contract; it was never started";
    }
    defaultLogger.event("runner.windows_sandbox.container_verified", { container: name, image_check_ok: created.ok, image_digest: created.stdout.trim() || undefined, image_match: created.ok && created.stdout.trim() === environment.image_digest, mount_inspect_ok: mounts.ok, mount_inspect_code: mounts.code, mount_inspect_timed_out: mounts.timedOut, mount_inspect_error: mounts.stderr.slice(-300) || undefined, mount_inspected: mounts.ok ? mounts.stdout.slice(0, 1800) : undefined, workspace_host_path: spec.workspaceDir, workspace_target: WINDOWS_WORKDIR, workspace_mode: spec.workspaceWritable ? "rw" : "ro", approved_to_start: approved, refusal: refusal || undefined }, approved ? "INFO" : "ERROR");
  }
  let accessVerified = false;
  if (approved) {
    const accessName = containerName();
    const token = hashJson({ pid: process.pid, time: process.hrtime.bigint().toString(), accessName }).slice(0, 16);
    const command = windowsAccessProbeCommand(spec.workspaceWritable === true, token);
    const accessArgs = windowsCreateArgs(c, accessName, "mount-access-probe", { workspaceDir: spec.workspaceDir, workspaceWritable: spec.workspaceWritable === true, env: {}, argv: ["cmd.exe", "/d", "/c", command] });
    defaultLogger.event("runner.windows_sandbox.mount_access_probe_started", { container: accessName, workload_user: "ContainerUser", workspace_host_path: spec.workspaceDir, workspace_target: WINDOWS_WORKDIR, access: spec.workspaceWritable ? "read-write" : "read-only" });
    const probeMade = await dockerExec(cli, accessArgs, CREATE_TIMEOUT_MS);
    const probeRun = probeMade.ok ? await dockerExec(cli, ["start", "-a", accessName], ACCESS_PROBE_TIMEOUT_MS) : probeMade;
    const probeGone = await removeVerified(cli, accessName);
    accessVerified = probeRun.ok && probeRun.stdout.includes(`CDAS_ACCESS_${token}`) && probeGone;
    checks.push({ name: "windows-workspace-access", ok: accessVerified, detail: "Workspace access tested as ContainerUser with probe cleanup verified" });
    defaultLogger.event(accessVerified ? "runner.windows_sandbox.mount_access_verified" : "runner.windows_sandbox.mount_access_failed", { container: accessName, workload_user: "ContainerUser", probe_create_ok: probeMade.ok, probe_run_ok: probeRun.ok, cleanup_verified: probeGone, workspace_access: spec.workspaceWritable ? "read-write" : "read-only", stdout_tail: probeRun.stdout.slice(-300) || undefined, stderr_tail: probeRun.stderr.slice(-300) || undefined }, accessVerified ? "INFO" : "ERROR");
    if (!accessVerified) { approved = false; refusal = "the Windows workspace was not accessible with the declared access as ContainerUser; workload was never started"; }
  }
  let run: Awaited<ReturnType<typeof dockerStream>>;
  try {
    run = approved
      ? await dockerStream(cli, ["start", "-a", name], spec.timeoutMs, spec.maxOutputBytes, stop, spec.signal)
      : { outcome: "SPAWN_ERROR", exit_code: null, stdout: "", stderr: made.stderr, error: made.ok ? refusal : `container could not be created: ${firstLine(made.stderr) || (made.timedOut ? "timed out" : `exit ${String(made.code)}`)}` };
  } catch (error) {
    // Cancellation may happen while waiting for the Docker action lease, before
    // dockerStream has started and installed its own cleanup handler.
    if (!spec.signal?.aborted) { await removeVerified(cli, name); throw error; }
    run = { outcome: "SPAWN_ERROR", exit_code: null, stdout: "", stderr: "", error: "Windows command cancelled before start (ABORT_ERR)" };
  }

  const cleanup = await removeVerified(cli, name);
  defaultLogger.event("runner.windows_sandbox.container_finished", { container: name, image: c.image, outcome: run.outcome, exit_code: run.exit_code, timeout_ms: spec.timeoutMs, cleanup_verified: cleanup, output_bytes: run.stdout.length + run.stderr.length, stdout_tail: run.stdout.slice(-500) || undefined, stderr_tail: run.stderr.slice(-500) || undefined }, run.outcome === "EXITED" && run.exit_code === 0 && cleanup ? "INFO" : "WARN");
  const reasons: string[] = [];
  if (!cleanup) reasons.push(`${SANDBOX_UNAVAILABLE}: container cleanup could not be verified`);
  if (run.outcome === "SPAWN_ERROR") reasons.push(`docker CLI spawn error: ${run.error ?? "unknown"}`);
  return {
    outcome: run.outcome, exit_code: run.exit_code, exit_signal_hint: run.outcome === "EXITED" && run.exit_code !== null && run.exit_code > 128 ? run.exit_code - 128 : null,
    stdout: run.stdout, stderr: run.stderr, reasons, evidence: evidence(cleanup), config_sha256: sha256Hex(JSON.stringify(evidence(cleanup))),
  };
}
