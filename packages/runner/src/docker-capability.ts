import { accessSync, constants, statSync } from "node:fs";
import { delimiter, extname, isAbsolute, join } from "node:path";
import { logSwallowed, systemClockNowMs } from "@cdas/core";
import { dockerExec, type DockerCli } from "./docker.js";

/**
 * Whether Docker can be used from this process, decided WITHOUT starting any docker command.
 *  - AVAILABLE: a docker program exists on disk. Readiness checks may follow.
 *  - UNAVAILABLE: no docker program was found. No docker command is ever started, and nothing waits.
 *  - CHECK_ERROR: the look-up itself failed. Docker is assumed neither present nor absent; the outcome is NOT_PERFORMED.
 * (Inside the sandbox container CDAS creates there is no docker program, so it is UNAVAILABLE there. Docker never runs inside a container.)
 */
export type DockerState = "AVAILABLE" | "UNAVAILABLE" | "CHECK_ERROR";
export interface DockerCapability { state: DockerState; reason: string; program: string | null }
/** ready: true = the daemon answered; false = it did not answer before the deadline; null = readiness was not attempted (state is not AVAILABLE). */
export interface DockerReadiness extends DockerCapability { ready: boolean | null; waited_ms: number }

/** One overall deadline for the daemon to answer, counted from the first check in the process and including the time the docker commands themselves take. */
export const DOCKER_READY_DEADLINE_MS = 300_000;
const DOCKER_POLL_MS = 5_000;
const DOCKER_CALL_MS = 20_000;
// Docker Desktop can return a successful CLI lookup while its Linux VM is
// definitively stopped. Retrying that response for the full readiness window
// blocks non-Docker tests (notably Vitest global setup) for five minutes.
const TERMINAL_DAEMON_ERRORS = /docker desktop is unable to start|cannot connect to the docker daemon|error during connect|docker daemon is not running/i;
/** A readiness answer of "not ready" is remembered this long, so concurrent and repeated callers do not each wait for the full deadline. */
const NOT_READY_REMEMBER_MS = 60_000;
/** Name of the environment variable that carries a readiness result from the vitest main process to its workers. */
export const DOCKER_STATE_ENV = "CDAS_DOCKER_STATE";

const checkError = (reason: string): DockerCapability => ({ state: "CHECK_ERROR", reason, program: null });

/** Looks for the docker program on disk. Starts nothing. On Windows only a file with an executable extension (PATHEXT) counts. */
export function detectDockerCapability(cli: DockerCli, platform: NodeJS.Platform = process.platform): DockerCapability {
  try {
    const bin = cli.bin;
    if (typeof bin !== "string" || bin.trim() === "") return checkError("the docker program name is empty");
    const win = platform === "win32";
    const hasDir = isAbsolute(bin) || /[\\/]/.test(bin);
    const pathVar = cli.env["PATH"] ?? cli.env["Path"];
    if (!hasDir && (typeof pathVar !== "string" || pathVar.trim() === "")) return checkError("PATH is not set, so the docker program cannot be looked up");
    const bases = hasDir ? [bin] : (pathVar as string).split(delimiter).filter((d) => d !== "").map((d) => join(d, bin));
    const pathext = win ? (cli.env["PATHEXT"] ?? ".EXE;.CMD;.BAT;.COM").split(";").map((e) => e.trim().toLowerCase()).filter((e) => e !== "") : [];
    const candidates: string[] = [];
    for (const b of bases) {
      if (!win) candidates.push(b);
      else if (pathext.includes(extname(b).toLowerCase())) candidates.push(b);
      else for (const x of pathext) candidates.push(b + x);
    }
    for (const c of candidates) {
      let isFile = false;
      try { isFile = statSync(c).isFile(); } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code === "ENOENT" || code === "ENOTDIR") continue;
        logSwallowed("docker.capability_stat_failed", e, { candidate: c.slice(0, 200) });
        return checkError(`could not look at ${c}: ${code ?? (e as Error).message}`);
      }
      if (!isFile) continue;
      if (!win) {
        try { accessSync(c, constants.X_OK); } catch (e) {
          const code = (e as NodeJS.ErrnoException).code;
          if (code === "EACCES" || code === "EPERM") continue; // a file named docker that cannot be run is not the docker program
          logSwallowed("docker.capability_access_failed", e, { candidate: c.slice(0, 200) });
          return checkError(`could not test whether ${c} can be run: ${code ?? (e as Error).message}`);
        }
      }
      return { state: "AVAILABLE", reason: `docker program found at ${c}`, program: c };
    }
    return { state: "UNAVAILABLE", reason: `the docker program was not found (looked for '${bin}' in ${bases.length} place(s)); no docker command was run`, program: null };
  } catch (e) {
    logSwallowed("docker.capability_check_failed", e);
    return checkError(`the look-up for the docker program failed: ${(e as Error).message}`);
  }
}

export function dockerStateEnvValue(r: DockerReadiness, bin: string): string {
  return JSON.stringify({ bin, state: r.state, reason: r.reason, program: r.program, ready: r.ready, waited_ms: r.waited_ms });
}

/** A readiness result handed down through CDAS_DOCKER_STATE, or null. A malformed value is logged and ignored, never trusted. */
function readinessFromEnv(bin: string): DockerReadiness | null {
  const raw = process.env[DOCKER_STATE_ENV];
  if (raw === undefined || raw === "") return null;
  try {
    const o = JSON.parse(raw) as Record<string, unknown>;
    const stateOk = o.state === "AVAILABLE" || o.state === "UNAVAILABLE" || o.state === "CHECK_ERROR";
    const ok = stateOk && typeof o.reason === "string" && (o.program === null || typeof o.program === "string")
      && (o.ready === null || typeof o.ready === "boolean") && typeof o.waited_ms === "number" && typeof o.bin === "string";
    if (!ok) { logSwallowed("docker.state_env_invalid", new Error("CDAS_DOCKER_STATE does not have the expected fields"), {}, "WARN"); return null; }
    if (o.bin !== bin) return null; // another docker program was asked about: decide for it separately
    return { state: o.state as DockerState, reason: o.reason as string, program: o.program as string | null, ready: o.ready as boolean | null, waited_ms: o.waited_ms as number };
  } catch (e) {
    logSwallowed("docker.state_env_invalid", e, {}, "WARN");
    return null;
  }
}

/** Runs `p` but gives up on waiting for it at the deadline (null), so no call can stretch the overall deadline. */
async function untilDeadline<T>(p: Promise<T>, ms: number): Promise<T | null> {
  let timer: NodeJS.Timeout | undefined;
  try { return await Promise.race([p, new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), Math.max(1, ms)); })]); }
  finally { if (timer !== undefined) clearTimeout(timer); }
}

async function pollReadiness(cli: DockerCli, cap: DockerCapability, deadlineMs: number, pollMs: number): Promise<DockerReadiness> {
  const start = systemClockNowMs();
  const end = start + deadlineMs;
  let last = "no response";
  for (;;) {
    const remaining = end - systemClockNowMs();
    if (remaining <= 0) break;
    const r = await untilDeadline(dockerExec(cli, ["version", "--format", "{{.Server.Version}}"], Math.min(DOCKER_CALL_MS, remaining)), remaining);
    if (r !== null && r.ok && r.stdout.trim() !== "") return { ...cap, reason: `docker daemon answered (server ${r.stdout.trim().slice(0, 40)})`, ready: true, waited_ms: systemClockNowMs() - start };
    last = r === null ? "the docker command had not finished when the deadline came" : (r.stderr.split(/\r?\n/)[0] || "no response");
    if (r !== null && TERMINAL_DAEMON_ERRORS.test(r.stderr)) {
      return { ...cap, reason: `docker daemon unavailable: ${last.slice(0, 240)}`, ready: false, waited_ms: systemClockNowMs() - start };
    }
    const left = end - systemClockNowMs();
    if (left <= 0) break;
    await new Promise((resolve) => setTimeout(resolve, Math.min(pollMs, left)));
  }
  return { ...cap, reason: `docker daemon not reachable after ${Math.round(deadlineMs / 1000)} s: ${last}`, ready: false, waited_ms: systemClockNowMs() - start };
}

const readinessCache = new Map<string, Promise<DockerReadiness>>();
export function clearDockerReadinessCache(): void { readinessCache.clear(); }

/**
 * The process-wide answer to "can Docker be used now?". Order: a result handed down in CDAS_DOCKER_STATE; the capability look-up (no command, no wait);
 * only when AVAILABLE, polling `docker version` every 5 s up to ONE deadline of 300 s. Concurrent callers share the same wait.
 * A ready daemon is remembered for the life of the process; a daemon that did not answer is remembered for 60 s, then asked again.
 * Never throws: a failure inside is returned as CHECK_ERROR.
 */
export function dockerReadiness(cli: DockerCli, opts: { deadlineMs?: number; pollMs?: number } = {}): Promise<DockerReadiness> {
  try {
    const handed = readinessFromEnv(cli.bin);
    if (handed !== null) return Promise.resolve(handed);
    const cap = detectDockerCapability(cli);
    if (cap.state !== "AVAILABLE") return Promise.resolve({ ...cap, ready: null, waited_ms: 0 });
    const hit = readinessCache.get(cli.bin);
    if (hit !== undefined) return hit;
    const p: Promise<DockerReadiness> = pollReadiness(cli, cap, opts.deadlineMs ?? DOCKER_READY_DEADLINE_MS, opts.pollMs ?? DOCKER_POLL_MS).then((r) => {
      if (r.ready !== true) setTimeout(() => { if (readinessCache.get(cli.bin) === p) readinessCache.delete(cli.bin); }, NOT_READY_REMEMBER_MS).unref();
      return r;
    }, (e: unknown) => {
      logSwallowed("docker.readiness_failed", e);
      readinessCache.delete(cli.bin);
      return { state: "CHECK_ERROR" as const, reason: `the readiness check failed: ${(e as Error).message}`, program: cap.program, ready: null, waited_ms: 0 };
    });
    readinessCache.set(cli.bin, p);
    return p;
  } catch (e) {
    logSwallowed("docker.readiness_failed", e);
    return Promise.resolve({ state: "CHECK_ERROR", reason: `the readiness check failed: ${(e as Error).message}`, program: null, ready: null, waited_ms: 0 });
  }
}
