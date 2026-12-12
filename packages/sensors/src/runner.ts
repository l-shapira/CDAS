import { spawn } from "node:child_process";
import { checkSpawnInputs, describeSpawnFailure, errorText, logSwallowed, systemClock } from "@cdas/core";
import { fileTimeOf, killTree, type Containment, type Lifetime } from "./containment.js";

/**
 * Deterministic process runner (comparison row 2). No shell, no inherited environment, a hard timeout,
 * and a hard output cap. Every way a run can end is classified; nothing is truncated silently.
 * On timeout or overflow the whole process tree is terminated and verified; after a normal exit the tree is
 * swept for leftover background processes (see containment.ts for what this can and cannot reach).
 * Durations are not recorded: they are not reproducible and must not reach evidence.
 */

export interface ProcessSpec {
  file: string;
  args: readonly string[];
  cwd: string;
  /** The complete child environment. Nothing from the CDAS process leaks in. */
  env: Readonly<Record<string, string>>;
  timeoutMs: number;
  /** Combined stdout + stderr cap. Exceeding it kills the process tree: OUTPUT_LIMIT. */
  maxOutputBytes: number;
}

export type ProcessOutcome = "EXITED" | "SIGNALED" | "TIMEOUT" | "OUTPUT_LIMIT" | "SPAWN_ERROR";

export interface ProcessResult {
  outcome: ProcessOutcome;
  exit_code: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  /** Spawn error code (e.g. ENOENT) when outcome is SPAWN_ERROR. */
  error: string | null;
  /** Plain-words reason and fix when outcome is SPAWN_ERROR (absent otherwise). */
  explanation?: string;
  /** Process-tree cleanup record; null only when nothing was spawned. */
  containment: Containment | null;
}

/**
 * On Windows, libuv copies these variables from the parent into a child environment that lacks them
 * (names compared case-insensitively). An undeclared copy would be an unbound input, so it is refused.
 */
export const WINDOWS_INHERITED_ENV = [
  "HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "PATH", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "USERDOMAIN", "USERNAME", "USERPROFILE", "WINDIR",
] as const;

/** Variables the child would silently inherit from this process. Empty means the given env is the whole env. */
export function implicitEnv(env: Readonly<Record<string, string>>, platform: NodeJS.Platform = process.platform,
  parent: NodeJS.ProcessEnv = process.env): string[] {
  if (platform !== "win32") return [];
  const has = (e: Readonly<Record<string, string | undefined>>, n: string) =>
    Object.keys(e).some((k) => k.toUpperCase() === n && e[k] !== undefined);
  return WINDOWS_INHERITED_ENV.filter((n) => has(parent, n) && !has(env, n));
}

export function runProcess(spec: ProcessSpec): Promise<ProcessResult> {
  const leaked = implicitEnv(spec.env);
  if (leaked.length) throw new Error(`runProcess: the child would silently inherit ${leaked.join(", ")}; declare them in the environment`);
  return new Promise((resolvePromise) => {
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let bytes = 0;
    let forced: "TIMEOUT" | "OUTPUT_LIMIT" | null = null;
    let spawnError: string | null = null;
    let explanation = "";
    let containment: Containment | null = null;
    let exited = false;
    let settled = false;

    // Taken before spawn: the root and every process it creates are created after this.
    const life: Lifetime = { from: fileTimeOf(Date.parse(systemClock.nowIso())), to: null };
    // CHECK before starting: a bad program name, argument or working folder is reported in words instead of a bare ENOENT.
    // (Node uses ENOENT for a missing program AND a missing working folder; this is what hid the dotnet failure.)
    const refusal = checkSpawnInputs(spec.file, spec.args, spec.cwd);
    if (refusal !== "") {
      logSwallowed("sensor_runner.refused", new Error(`starting '${String(spec.file)}': ${refusal}`), {}, "ERROR");
      resolvePromise({ outcome: "SPAWN_ERROR", exit_code: null, signal: null, stdout: "", stderr: "", error: "REFUSED", explanation: refusal, containment: null });
      return;
    }
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(spec.file, [...spec.args], {
        cwd: spec.cwd, env: { ...spec.env }, shell: false, windowsHide: true, stdio: ["ignore", "pipe", "pipe"],
        // POSIX: own process group, so the whole group can be killed and checked.
        detached: process.platform !== "win32",
      });
    } catch (e) {
      logSwallowed("sensor_runner.spawn_threw", e, { file: String(spec.file).slice(0, 200) }, "ERROR");
      resolvePromise({ outcome: "SPAWN_ERROR", exit_code: null, signal: null, stdout: "", stderr: "", error: "SPAWN_THREW", explanation: errorText(e), containment: null });
      return;
    }
    if (child.stdout === null || child.stderr === null) {
      logSwallowed("sensor_runner.no_pipes", new Error(`'${spec.file}' started without output pipes`), {}, "ERROR");
      resolvePromise({ outcome: "SPAWN_ERROR", exit_code: null, signal: null, stdout: "", stderr: "", error: "NO_PIPES", explanation: "the process started without output pipes", containment: null });
      return;
    }
    const kill = (why: "TIMEOUT" | "OUTPUT_LIMIT") => {
      if (forced !== null || child.pid === undefined) return;
      forced = why;
      containment = killTree(child.pid, !exited, why, life);
    };
    const timer = setTimeout(() => kill("TIMEOUT"), spec.timeoutMs);
    const collect = (sink: Buffer[]) => (b: Buffer) => {
      if (forced !== null) return;
      bytes += b.length;
      if (bytes > spec.maxOutputBytes) kill("OUTPUT_LIMIT");
      else sink.push(b);
    };
    child.stdout.on("data", collect(out));
    child.stderr.on("data", collect(err));
    child.on("exit", () => { exited = true; life.to = fileTimeOf(Date.parse(systemClock.nowIso())); });

    const finish = (code: number | null, signal: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // Normal exit: sweep for background processes the tool left behind.
      if (containment === null && child.pid !== undefined) containment = killTree(child.pid, false, "EXIT", life);
      const outcome: ProcessOutcome = spawnError !== null ? "SPAWN_ERROR" : forced ?? (code === null ? "SIGNALED" : "EXITED");
      resolvePromise({
        outcome,
        exit_code: outcome === "EXITED" ? code : null,
        signal: outcome === "SIGNALED" ? signal : null,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
        error: spawnError,
        ...(explanation !== "" ? { explanation } : {}),
        containment,
      });
    };
    child.on("error", (e: NodeJS.ErrnoException) => {
      spawnError = e.code ?? e.message;
      // Logged with the reason in words (program missing vs working folder missing vs not allowed to run) and what to do.
      explanation = describeSpawnFailure({ error: e, status: null, signal: null }, spec.file, spec.cwd, spec.env, `starting '${spec.file}'`);
      logSwallowed("sensor_runner.spawn_failed", new Error(explanation), { file: String(spec.file).slice(0, 200) }, "ERROR");
      // 'close' may not follow a failed spawn.
      if (child.pid === undefined) finish(null, null);
    });
    child.on("close", (code, signal) => finish(code, signal));
  });
}
