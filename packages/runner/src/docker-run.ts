import { checkedSpawnAsync, defaultLogger, systemClockNowMs } from "@cdas/core";
import { randomUUID } from "node:crypto";
import { DockerActionUnverified, withDockerAction } from "./docker-queue.js";
import { dockerActionIdleVerifier, type DockerCli } from "./docker.js";

const DOCKER_CLI_ENV_NAMES = [
  "SystemRoot", "SYSTEMROOT", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "ProgramData",
  "ProgramFiles", "PATH", "Path", "HOME", "TEMP", "TMP", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
] as const;

/** Use only Docker connection/runtime variables plus caller overrides for curated Docker subprocess environments. */
export function dockerCommandEnvironment(env?: NodeJS.ProcessEnv): NodeJS.ProcessEnv | undefined {
  if (env === undefined) return undefined;
  const inherited: NodeJS.ProcessEnv = {};
  for (const name of DOCKER_CLI_ENV_NAMES) {
    const value = process.env[name];
    if (value !== undefined) inherited[name] = value;
  }
  const merged = { ...inherited, ...env };
  if (env.DOCKER_CONTEXT && env.DOCKER_HOST === undefined) delete merged.DOCKER_HOST;
  return merged;
}

/** Event-loop-safe Docker CLI execution for operations that can outlive a short control command. */
export async function dockerCheckedRunAsync(args: readonly string[], env?: NodeJS.ProcessEnv, timeoutMs = 240_000, signal?: AbortSignal): Promise<{ stdout: string; stderr: string }> {
  const bin = process.env.CDAS_DOCKER !== undefined && process.env.CDAS_DOCKER !== "" ? process.env.CDAS_DOCKER : "docker";
  const commandEnv = dockerCommandEnvironment(env);
  const idleEnv = Object.fromEntries(DOCKER_CLI_ENV_NAMES.map(name => [name, commandEnv?.[name] ?? process.env[name]]).filter((entry): entry is [string, string] => typeof entry[1] === "string"));
  const deadlineMs = systemClockNowMs() + timeoutMs;
  return withDockerAction(() => dockerCheckedRunExclusive(args, env, deadlineMs, signal), signal, dockerActionIdleVerifier({ bin, env: idleEnv } satisfies DockerCli), deadlineMs);
}

async function dockerCheckedRunExclusive(args: readonly string[], env: NodeJS.ProcessEnv | undefined, deadlineMs: number, signal?: AbortSignal): Promise<{ stdout: string; stderr: string }> {
  const bin = process.env.CDAS_DOCKER !== undefined && process.env.CDAS_DOCKER !== "" ? process.env.CDAS_DOCKER : "docker";
  const commandEnv = dockerCommandEnvironment(env);
  const commandId = randomUUID();
  const started = systemClockNowMs();
  const timeoutMs = deadlineMs - started;
  if (timeoutMs <= 0) throw Object.assign(new Error("CDAS run time budget expired before the Docker command could start"), { code: "RUN_BUDGET_EXHAUSTED" });
  const r = await checkedSpawnAsync("docker.command", `running 'docker ${String(args[0] ?? "")}'`, bin, args, {
    ...(commandEnv !== undefined ? { env: commandEnv } : {}), maxOutputBytes: 64 * 1024 * 1024, timeout: timeoutMs, ...(signal ? { signal } : {}),
  });
  const transcript = defaultLogger.containerOutput?.(args[0] ?? "docker", r.stdout, r.stderr);
  if (transcript) defaultLogger.event("docker.checked.transcript", { command_id: commandId, transcript });
  if (!r.ok) {
    // The event links to a separate transcript, keeping Docker output out of daily event lines.
    const fields = { operation_id: commandId, command_id: commandId, command_type: args.slice(0, 2).join(" ") || "unknown", bin, elapsed_ms: systemClockNowMs() - started, timeout_ms: timeoutMs, inactivity_timeout_ms: r.inactivityTimeoutMs, timeout_kind: r.timeoutKind, exit_code: r.status, signal: r.signal, error_code: r.code, timed_out: r.timedOut, aborted: r.code === "ABORT_ERR", termination: r.termination, cleanup_status: r.timedOut || r.code === "ABORT_ERR" ? "CLEANUP_UNVERIFIED" : "not_applicable", diagnostic_reference: `logger:docker.checked.${commandId}`, stdout_bytes: Buffer.byteLength(r.stdout), stderr_bytes: Buffer.byteLength(r.stderr) };
    defaultLogger.event(r.timedOut ? "docker.checked.timeout" : "docker.checked.failed", fields, "ERROR");
    const sanitizedArgs = args.slice(0, 8).map((arg, i) => {
      if (/^(?:--?(?:password|passwd|token|secret|credential|api[-_]?key|authorization))$/i.test(args[i - 1] ?? "")) return "[redacted]";
      const assignment = /^([^=]*(?:pass(?:word)?|token|secret|credential|authorization|api[_-]?key)[^=]*)=(.*)$/i.exec(arg);
      return assignment ? `${assignment[1]}=[redacted]` : arg;
    });
    defaultLogger.event("docker.checked.failure.debug", { ...fields, args_count: args.length, args_preview: sanitizedArgs.join(" ").slice(0, 250), failure_summary: r.timedOut ? "process timeout" : r.code || `exit status ${String(r.status)}` }, "DEBUG");
    // Captured output remains available in cause for the operation's result, but must not travel in an
    // exception message: callers log those messages during failure handling.
    const Failure = r.timedOut || r.code === "ABORT_ERR" || r.code === "ENOBUFS" ? DockerActionUnverified : Error;
    throw new Failure(`${bin}: Docker ${args[0] ?? "command"} failed (${r.code || `exit status ${String(r.status)}`}${r.timedOut ? "; timed out" : ""})`, { cause: { ...r, commandId } });
  }
  defaultLogger.event("docker.checked.end", { command_id: commandId, command_type: args[0] ?? "unknown", elapsed_ms: systemClockNowMs() - started, timeout_ms: timeoutMs, status: r.status, stdout_bytes: Buffer.byteLength(r.stdout), stderr_bytes: Buffer.byteLength(r.stderr) });
  return { stdout: r.stdout, stderr: r.stderr };
}
