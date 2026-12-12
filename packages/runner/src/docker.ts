import { execFile, spawn } from "node:child_process";
import { DockerActionUnverified, withDockerAction, withDockerCleanup, type DockerIdleVerifier } from "./docker-queue.js";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { checkSpawnInputs, defaultLogger, describeSpawnFailure, logSwallowed, resolveOnPath, systemClockNowMs } from "@cdas/core";

/**
 * Thin, deterministic wrapper over the Docker CLI. Control-plane only: it never receives the reviewed repository's
 * environment. The environment passed to the docker CLI is the minimum the CLI needs to find its engine; it is
 * not recorded as reviewed-subject input.
 */

export interface DockerCli {
  bin: string;
  env: Record<string, string>;
}

/** Verify the selected daemon has no active CDAS container or Buildx build before releasing an unverified lease. */
export function dockerActionIdleVerifier(cli: DockerCli): DockerIdleVerifier {
  return async () => {
    const platform = await dockerExecExclusive(cli, ["info", "--format", "{{.OSType}}/{{.Architecture}}"], 15_000);
    const platformValid = platform.ok && /^[a-z0-9_-]+\/[a-z0-9_-]+$/i.test(platform.stdout.trim());
    defaultLogger.event("docker.queue.idle_verification", { check: "daemon-platform", ok: platformValid, exit_code: platform.code, timed_out: platform.timedOut, stdout_bytes: Buffer.byteLength(platform.stdout), stderr_bytes: Buffer.byteLength(platform.stderr) }, platformValid ? "INFO" : "WARN");
    if (!platformValid) return false;
    const builds = await dockerExecExclusive(cli, ["buildx", "history", "ls", "--filter", "status=running", "--format", "{{.ID}}"], 30_000);
    const buildsIdle = builds.ok && builds.stdout.trim() === "";
    defaultLogger.event("docker.queue.idle_verification", { check: "buildx-running", ok: buildsIdle, exit_code: builds.code, timed_out: builds.timedOut, stdout_bytes: Buffer.byteLength(builds.stdout), stderr_bytes: Buffer.byteLength(builds.stderr) }, buildsIdle ? "INFO" : "WARN");
    if (!buildsIdle) return false;
    const containers = await dockerExecExclusive(cli, ["ps", "--filter", "label=cdas.run", "--format", "{{.ID}}"], 15_000);
    const containersIdle = containers.ok && containers.stdout.trim() === "";
    defaultLogger.event("docker.queue.idle_verification", { check: "cdas-containers", ok: containersIdle, exit_code: containers.code, timed_out: containers.timedOut, stdout_bytes: Buffer.byteLength(containers.stdout), stderr_bytes: Buffer.byteLength(containers.stderr) }, containersIdle ? "INFO" : "WARN");
    return containersIdle;
  };
}

const PASS_THROUGH = ["SystemRoot", "SYSTEMROOT", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "ProgramData",
  "ProgramFiles", "PATH", "Path", "HOME", "TEMP", "TMP", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"] as const;

/** Locate the docker CLI. `override` wins; otherwise the Docker Desktop install, otherwise PATH lookup by name. */
export function discoverDocker(override?: string): DockerCli {
  let bin = override;
  if (bin === undefined) {
    const pf = process.env.ProgramFiles ?? "C:\\Program Files";
    const desktop = join(pf, "Docker", "Docker", "resources", "bin", "docker.exe");
    bin = process.platform === "win32" && existsSync(desktop) ? desktop : "docker";
  }
  const env: Record<string, string> = {};
  for (const k of PASS_THROUGH) {
    const v = process.env[k];
    if (v !== undefined) env[k] = v;
  }
  return { bin, env };
}

/** Return a DockerCli bound to a specific Docker context (clearing DOCKER_HOST so Docker CLI honors DOCKER_CONTEXT). */
export function dockerCliWithContext(cli: DockerCli, context?: string): DockerCli {
  if (!context) return cli;
  const env: Record<string, string> = { ...cli.env, DOCKER_CONTEXT: context };
  delete env.DOCKER_HOST;
  return { bin: cli.bin, env };
}

/** True when two docker program paths name the same program. Separators (\ and /) never matter; on Windows letter case and a trailing ".exe" do not matter either (PATHEXT finds docker.exe for "docker"). */
export function sameExecutable(a: string, b: string): boolean {
  const norm = (p: string): string => {
    const s = p.trim().replace(/\\/g, "/");
    return process.platform === "win32" ? s.toLowerCase().replace(/\.exe$/, "") : s;
  };
  return norm(a) === norm(b);
}

export interface ExecResult {
  ok: boolean;
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  /** System-level error (docker daemon/process failure) vs app-level (command exit code). */
  errorType?: "SYSTEM_EXECUTION_EXCEPTION" | "APPLICATION_NOT_READY" | null;
  /** Set if a system-level error occurred that should break retry loops. */
  isFatal?: boolean;
}

/** Keep arguments useful for diagnosing mount/CLI failures without recording values passed through --env. */
function diagnosticArgs(args: readonly string[]): string[] {
  const redactAssignment = (arg: string): string => {
    const m = /^([^=]*(?:pass(?:word)?|token|secret|credential|authorization|api[_-]?key)[^=]*)=(.*)$/i.exec(arg);
    return m ? `${m[1]}=[redacted]` : arg;
  };
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (/^--?(?:password|passwd|token|secret|credential|api[-_]?key|authorization)$/i.test(arg)) { out.push(arg, "[redacted]"); i++; }
    else if (arg === "--env") { out.push(arg, (args[i + 1] ?? "").split("=", 1)[0] + "=[redacted]"); i++; }
    else if (arg.startsWith("--env=")) out.push(`--env=${arg.slice(6).split("=", 1)[0]}=[redacted]`);
    else out.push(redactAssignment(arg));
  }
  return out;
}

/** Run a short docker control command (never reviewed code). Never throws. */
export function dockerExec(cli: DockerCli, args: readonly string[], timeoutMs = 30_000): Promise<ExecResult> {
  return withDockerAction(() => dockerExecExclusive(cli, args, timeoutMs), undefined, dockerActionIdleVerifier(cli));
}

function dockerExecExclusive(cli: DockerCli, args: readonly string[], timeoutMs: number): Promise<ExecResult> {
  const startedAt = systemClockNowMs();
  const command = args[0] ?? "";
  const safeArgs = diagnosticArgs(args);
  defaultLogger.event("docker.exec.start", { bin: cli.bin, command, args: safeArgs, timeout_ms: timeoutMs });
  const bad = checkSpawnInputs(cli.bin, args, undefined);
  if (bad !== "") {
    defaultLogger.event("docker.exec.refused", { bin: cli.bin, command, reason: bad, elapsed_ms: systemClockNowMs() - startedAt }, "ERROR");
    logSwallowed("docker.exec_refused", new Error(`running 'docker ${String(args[0] ?? "")}': ${bad}`), {}, "ERROR");
    return Promise.resolve({ ok: false, code: null, stdout: "", stderr: bad, timedOut: false });
  }
  const run = (bin: string, maxBuffer: number, attempt: number): Promise<ExecResult> => new Promise((resolve, reject) => {
    execFile(bin, [...args], { env: cli.env, windowsHide: true, timeout: timeoutMs, maxBuffer, encoding: "utf8" },
      (err, stdout, stderr) => {
        const e = err as (NodeJS.ErrnoException & { killed?: boolean; code?: number | string }) | null;
        const code = e === null ? 0 : typeof e.code === "number" ? e.code : null;
        const { type: errorType, isFatal } = classifyExitCode(code, String(stderr));
        const result: ExecResult = {
          ok: e === null, code, stdout: String(stdout), stderr: String(stderr), timedOut: e?.killed === true && e.code !== "ERR_CHILD_PROCESS_STDIO_MAXBUFFER",
          errorType: e === null ? null : errorType, isFatal: e === null ? false : isFatal,
        };
        const transcript = defaultLogger.containerOutput?.(command, result.stdout, result.stderr);
        if (transcript) defaultLogger.event("docker.exec.transcript", { command, attempt, transcript });
        if (e?.killed === true) {
          reject(new DockerActionUnverified("Docker CLI was terminated; daemon-side work is unverified. Docker queue remains blocked."));
          return;
        }
        if (e === null) {
          defaultLogger.event("docker.exec.end", { bin, command, exit_code: 0, elapsed_ms: systemClockNowMs() - startedAt, stdout_bytes: result.stdout.length, stderr_bytes: result.stderr.length });
          resolve(result); return;
        }
        // CORRECTION 1: docker was not found by name; use the Docker Desktop copy if it exists, once. An explicit path
        // (the caller chose that exact file) is never swapped for another one: a wrong path is reported, not hidden.
        if (e.code === "ENOENT" && attempt === 0 && !/[\\/]/.test(bin)) {
          const alt = resolveOnPath(bin, cli.env) === null ? dockerFallback() : null;
          if (alt !== null && alt !== bin) {
            logSwallowed("docker.exec.corrected", new Error(`'${bin}' was not found; using ${alt} instead`), {}, "INFO");
            void run(alt, maxBuffer, 1).then(resolve, reject);
            return;
          }
        }
        // CORRECTION 2: output larger than the cap; run again once with a 4x larger cap.
        if (e.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER" && attempt < 2) {
          logSwallowed("docker.exec.corrected", new Error(`output over ${maxBuffer} bytes; running again with ${maxBuffer * 4}`), {}, "INFO");
          void run(bin, maxBuffer * 4, attempt + 1).then(resolve, reject);
          return;
        }
        defaultLogger.event(result.timedOut ? "docker.exec.timeout" : "docker.exec.failed", {
          bin, command, args: safeArgs, elapsed_ms: systemClockNowMs() - startedAt, timeout_ms: timeoutMs,
          exit_code: code, killed: false, attempt, error_code: typeof e.code === "string" ? e.code : undefined,
          stdout_bytes: result.stdout.length, stderr_bytes: result.stderr.length,
        }, result.timedOut ? "ERROR" : "WARN");
        const why = describeSpawnFailure({ error: e, status: code, signal: null }, bin, undefined, cli.env, `running 'docker ${String(args[0] ?? "")}'`);
        // Structured logging: distinguish system-level vs app-level failures
        if (isFatal) {
          logSwallowed("docker.exec.system_failure", new Error(`${errorType}: Docker CLI failed; inspect the command status and Docker daemon logs`), { bin, code, command: String(args[0] ?? ""), attempt }, "ERROR");
        } else {
          logSwallowed("docker.exec.app_not_ready", new Error("Docker command did not complete successfully"), { bin, code, command: String(args[0] ?? "") }, "INFO");
        }
        if (result.code === null && result.stderr.trim() === "") result.stderr = why;
        resolve(result);
      });
  });
  return run(cli.bin, 4 * 1024 * 1024, 0);
}

/** Docker Desktop's CLI on Windows, if installed; null elsewhere. */
function dockerFallback(): string | null {
  if (process.platform !== "win32") return null;
  const p = join(process.env.ProgramFiles ?? "C:\\Program Files", "Docker", "Docker", "resources", "bin", "docker.exe");
  return existsSync(p) ? p : null;
}

/** Classify exit codes into system-level (infrastructure) vs app-level (command) failures. */
function classifyExitCode(code: number | null, stderr: string): { type: "SYSTEM_EXECUTION_EXCEPTION" | "APPLICATION_NOT_READY"; isFatal: boolean } {
  if (code === null) return { type: "SYSTEM_EXECUTION_EXCEPTION", isFatal: true };
  if (code === 0) return { type: "APPLICATION_NOT_READY", isFatal: false };
  // System-level exit codes: Docker daemon errors, command not found, cannot execute
  if (code >= 125) return { type: "SYSTEM_EXECUTION_EXCEPTION", isFatal: true };
  if (code === 126) return { type: "SYSTEM_EXECUTION_EXCEPTION", isFatal: true }; // Command cannot be invoked
  if (code === 127) return { type: "SYSTEM_EXECUTION_EXCEPTION", isFatal: true }; // Command not found
  // Windows-specific errors reported as part of stderr
  if (stderr.includes("virus") || stderr.includes("unwanted software") || stderr.includes("cannot be started")) {
    return { type: "SYSTEM_EXECUTION_EXCEPTION", isFatal: true };
  }
  // App-level: normal command failures (exit code 1-124)
  return { type: "APPLICATION_NOT_READY", isFatal: false };
}

export interface StreamedRun {
  outcome: "EXITED" | "TIMEOUT" | "OUTPUT_LIMIT" | "SPAWN_ERROR";
  exit_code: number | null;
  stdout: string;
  stderr: string;
  error: string | null;
}

/**
 * Run `docker run ...` with caps. On timeout or output overflow `onKill` is invoked (it must stop the container);
 * the CLI process itself is then killed too.
 */
export function dockerStream(cli: DockerCli, args: readonly string[], timeoutMs: number, maxOutputBytes: number,
  onKill: () => Promise<void>, signal?: AbortSignal): Promise<StreamedRun> {
  return withDockerAction(() => dockerStreamExclusive(cli, args, timeoutMs, maxOutputBytes, onKill, signal), signal, dockerActionIdleVerifier(cli));
}

function dockerStreamExclusive(cli: DockerCli, args: readonly string[], timeoutMs: number, maxOutputBytes: number,
  onKill: () => Promise<void>, signal?: AbortSignal): Promise<StreamedRun> {
  return new Promise((resolve, reject) => {
    const startedAt = systemClockNowMs();
    const command = args[0] ?? "";
    const safeArgs = diagnosticArgs(args);
    defaultLogger.event("docker.stream.start", { bin: cli.bin, command, args: safeArgs, timeout_ms: Number.isFinite(timeoutMs) ? timeoutMs : null, output_limit_bytes: maxOutputBytes });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let bytes = 0;
    let forced: "TIMEOUT" | "OUTPUT_LIMIT" | "CANCELLED" | null = null;
    let spawnError: string | null = null;
    let settled = false;
    let heartbeatCount = 0;
    const bad = checkSpawnInputs(cli.bin, args, undefined);
    if (bad !== "") {
      logSwallowed("docker.stream_refused", new Error(`running 'docker ${String(args[0] ?? "")}': ${bad}`), {}, "ERROR");
      resolve({ outcome: "SPAWN_ERROR", exit_code: null, stdout: "", stderr: "", error: bad });
      return;
    }
    const child = spawn(cli.bin, [...args], { env: cli.env, shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const kill = (why: "TIMEOUT" | "OUTPUT_LIMIT" | "CANCELLED") => {
      if (forced !== null) return;
      forced = why;
      // Cleanup runs only after close, retaining the lease until the container stops.
      child.kill("SIGKILL");
      defaultLogger.event("docker.stream.limit_reached", { bin: cli.bin, command, args: safeArgs, reason: why, elapsed_ms: systemClockNowMs() - startedAt, timeout_ms: Number.isFinite(timeoutMs) ? timeoutMs : null, bytes_received: bytes, output_limit_bytes: maxOutputBytes }, "ERROR");
    };
    const abort = () => kill("CANCELLED");
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
    // A non-finite timeout (Stage 16a companions and their hold) means no time limit: the run ends when the process does.
    const timer = Number.isFinite(timeoutMs) ? setTimeout(() => kill("TIMEOUT"), timeoutMs) : undefined;
    const heartbeat = setInterval(() => {
      heartbeatCount++;
      defaultLogger.event("docker.stream.heartbeat", { bin: cli.bin, command, elapsed_ms: systemClockNowMs() - startedAt, timeout_ms: Number.isFinite(timeoutMs) ? timeoutMs : null, bytes_received: bytes, output_limit_bytes: maxOutputBytes, heartbeat: heartbeatCount });
    }, 20_000);
    const collect = (sink: Buffer[]) => (b: Buffer) => {
      if (forced !== null) return;
      bytes += b.length;
      if (bytes > maxOutputBytes) {
        const remaining = maxOutputBytes - (bytes - b.length);
        if (remaining > 0) sink.push(b.subarray(0, remaining));
        kill("OUTPUT_LIMIT");
      } else sink.push(b);
    };
    child.stdout.on("data", collect(out));
    child.stderr.on("data", collect(err));
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(heartbeat);
      signal?.removeEventListener("abort", abort);
      const result: StreamedRun = {
        outcome: spawnError !== null || forced === "CANCELLED" ? "SPAWN_ERROR" : forced ?? "EXITED",
        exit_code: forced === null && spawnError === null ? code : null,
        stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8"), error: forced === "CANCELLED" ? "Docker command cancelled (ABORT_ERR)" : spawnError,
      };
      const transcript = defaultLogger.containerOutput?.(command, result.stdout, result.stderr);
      defaultLogger.event("docker.stream.end", { bin: cli.bin, command, outcome: result.outcome, exit_code: result.exit_code, elapsed_ms: systemClockNowMs() - startedAt, timeout_ms: Number.isFinite(timeoutMs) ? timeoutMs : null, output_limit_bytes: maxOutputBytes, output_bytes: bytes, stdout_bytes: Buffer.byteLength(result.stdout), stderr_bytes: Buffer.byteLength(result.stderr), transcript, error: result.error ?? undefined }, result.outcome === "EXITED" ? "INFO" : "WARN");
      if (forced !== null) {
        void withDockerCleanup(onKill).then(() => {
          defaultLogger.event("docker.stream.container_stop_complete", { command, reason: forced, elapsed_ms: systemClockNowMs() - startedAt });
          resolve(result);
        }).catch((e: unknown) => {
          logSwallowed("docker.stream.container_stop_failed", e, { command, reason: forced }, "ERROR");
          reject(new DockerActionUnverified("Docker container cleanup failed; Docker queue remains blocked.", { cause: e }));
        });
      } else resolve(result);
    };
    child.on("error", (e: NodeJS.ErrnoException) => {
      spawnError = e.code ?? e.message;
      // The sentence says whether the docker program or the working folder is the problem, and what to do about it.
      logSwallowed("docker.spawn_failed", new Error(describeSpawnFailure({ error: e, status: null, signal: null }, cli.bin, undefined, cli.env, `starting docker ${args[0] ?? ""}`)), { bin: cli.bin }, "ERROR");
      if (child.pid === undefined) finish(null);
    });
    child.on("close", (code) => finish(code));
  });
}
