import { systemClockNowMs } from "./clock.js";
import { spawn, spawnSync, type SpawnOptions, type SpawnSyncOptionsWithStringEncoding } from "node:child_process";
import { existsSync, mkdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, isAbsolute, join } from "node:path";
import { defaultLogger, errorText, logSwallowed } from "./logger.js";

/**
 * Every program CDAS starts (git, docker, dotnet, npm, scanners, helpers) goes through here so a failure can be understood from the log alone,
 * and so the failures that can be safely fixed are fixed. Node reports ENOENT both when the PROGRAM is not found and when the WORKING FOLDER is
 * missing; this tells the two apart, and it also separates "ran and exited non-zero", "killed by a signal", "timed out" and "output too large".
 * The checks run BEFORE the program starts, so a bad call is refused with a sentence that says what is wrong and what to do.
 * Nothing here throws: callers always get a report.
 */

export const SPAWN_LIMITS = { program: 4096, arg: 32768, args: 4096, stderrTail: 1200 } as const;

export interface SpawnReport {
  /** true only when the program started, exited normally with status 0 and was not cut off. */
  ok: boolean;
  /** Exit status; null when it did not exit (never started, killed, timed out). */
  status: number | null;
  signal: string | null;
  /** Node error code (ENOENT, ETIMEDOUT, ENOBUFS, EACCES, ...) or "" when none. */
  code: string;
  timedOut: boolean;
  /** Which configured deadline stopped the process, if any. */
  timeoutKind?: "overall" | "inactivity";
  /** Configured output-inactivity limit, when enabled. */
  inactivityTimeoutMs?: number;
  /** true when the program was refused before it was started. */
  refused: boolean;
  stdout: string;
  stderr: string;
  /** One plain sentence: what happened, why it matters and what to do. Empty when ok. */
  explanation: string;
  /** Every automatic correction applied before this result (empty when the first try worked). */
  corrections: string[];
  /** How the timed-out or cancelled process was stopped. */
  termination?: "process_tree" | "single_process" | "unverified";
}

/** Asynchronous counterpart for long-running work. Unlike checkedSpawnSync, this never blocks the Node event loop. */
export function checkedSpawnAsync(event: string, where: string, program: string, args: readonly string[], options: Omit<SpawnOptions, "stdio"> & { timeout?: number; inactivityTimeout?: number; maxOutputBytes?: number; quietStatuses?: readonly number[]; signal?: AbortSignal } = {}): Promise<SpawnReport> {
  const started = systemClockNowMs();
  const { timeout = 240_000, inactivityTimeout, maxOutputBytes = 64 * 1024 * 1024, signal, quietStatuses, ...spawnOptions } = options;
  const env = (spawnOptions.env ?? process.env) as NodeJS.ProcessEnv;
  const cwd = typeof spawnOptions.cwd === "string" ? spawnOptions.cwd : undefined;
  const safeArgs = args.map((arg, i) => {
    if (/^(?:--?(?:password|passwd|token|secret|credential|api[-_]?key|authorization))$/i.test(args[i - 1] ?? "")) return "[redacted]";
    const assignment = /^([^=]*(?:pass(?:word)?|token|secret|credential|authorization|api[_-]?key)[^=]*)=(.*)$/i.exec(arg);
    return assignment ? `${assignment[1]}=[redacted]` : arg;
  });
  const finish = (report: SpawnReport): SpawnReport => {
    const ok = report.ok;
    defaultLogger.event(report.timedOut ? "process.command.timeout" : ok ? "process.command.end" : "process.command.failed", {
      event, program: String(program).slice(0, 200), args: safeArgs.slice(0, 16).join(" ").slice(0, 500), cwd,
      elapsed_ms: systemClockNowMs() - started, timeout_ms: timeout, status: report.status, signal: report.signal,
      error_code: report.code || undefined, timed_out: report.timedOut, timeout_kind: report.timeoutKind,
      inactivity_timeout_ms: inactivityTimeout, aborted: signal?.aborted ?? false,
      stdout_bytes: Buffer.byteLength(report.stdout), stderr_bytes: Buffer.byteLength(report.stderr),
      failure_summary: ok ? undefined : report.timedOut ? "process timeout" : report.code || `exit status ${String(report.status)}`, termination: report.termination,
    }, ok || (report.status !== null && quietStatuses?.includes(report.status)) ? "INFO" : "ERROR");
    return report;
  };
  const bad = checkSpawnInputs(program, args, cwd);
  if (bad) return Promise.resolve(finish({ ok: false, status: null, signal: null, code: "REFUSED", timedOut: false, refused: true, stdout: "", stderr: "", explanation: `${where}: refused before starting. ${bad}.`, corrections: [] }));
  return new Promise((resolve) => {
    let child: ReturnType<typeof spawn>;
    let stdout = ""; let stderr = ""; let outputBytes = 0; let timedOut = false; let inactivityTimedOut = false; let aborted = false; let overflow = false; let settled = false; let termination: SpawnReport["termination"];
    let inactivityTimer: NodeJS.Timeout | undefined; let escalationTimer: NodeJS.Timeout | undefined; let killWatchdog: NodeJS.Timeout | undefined;
    const stoppedReport = (termination: NonNullable<SpawnReport["termination"]>, signalOverride?: NodeJS.Signals): SpawnReport => {
      const code = timedOut ? inactivityTimedOut ? "ETIMEDOUT_IDLE" : "ETIMEDOUT" : aborted ? "ABORT_ERR" : overflow ? "ENOBUFS" : "";
      const explanation = timedOut ? inactivityTimedOut ? `${where}: '${program}' produced no output for ${inactivityTimeout} ms and was terminated (overall limit ${timeout} ms).` : `${where}: '${program}' exceeded ${timeout} ms and was terminated.` : aborted ? `${where}: '${program}' was cancelled and terminated.` : `${where}: '${program}' exceeded the ${maxOutputBytes}-byte output limit and was terminated.`;
      return { ok: false, status: child.exitCode, signal: child.signalCode ?? signalOverride ?? null, code, timedOut,
        ...(timedOut ? { timeoutKind: inactivityTimedOut ? "inactivity" as const : "overall" as const } : {}),
        ...(inactivityTimeout !== undefined ? { inactivityTimeoutMs: inactivityTimeout } : {}),
        refused: false, stdout, stderr, explanation, corrections: [], termination };
    };
    const settle = (report: SpawnReport): void => { if (settled) return; settled = true; clearTimeout(timer); if (inactivityTimer) clearTimeout(inactivityTimer); if (escalationTimer) clearTimeout(escalationTimer); if (killWatchdog) clearTimeout(killWatchdog); signal?.removeEventListener("abort", abort); resolve(finish(report)); };
    const forceStop = (): void => {
      if (settled) return;
      if (process.platform !== "win32" || child.pid === undefined) {
        child.kill("SIGKILL");
        termination = "single_process";
        killWatchdog = setTimeout(() => settle(stoppedReport("unverified", "SIGKILL")), 2500).unref();
        return;
      }
      const systemRoot = env.SystemRoot ?? env.SYSTEMROOT ?? process.env.SystemRoot ?? process.env.SYSTEMROOT ?? "C:\\Windows";
      let killer: ReturnType<typeof spawn>;
      try {
        killer = spawn(join(systemRoot, "System32", "taskkill.exe"), ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
      } catch {
        child.kill("SIGKILL");
        termination = "unverified";
        killWatchdog = setTimeout(() => settle(stoppedReport("unverified", "SIGKILL")), 2500).unref();
        return;
      }
      let killerSettled = false;
      const fallback = (): void => {
        if (killerSettled || settled) return;
        killerSettled = true;
        if (killWatchdog) clearTimeout(killWatchdog);
        child.kill("SIGKILL");
        termination = "unverified";
        killWatchdog = setTimeout(() => settle(stoppedReport("unverified", "SIGKILL")), 2500).unref();
      };
      killer.once("error", fallback);
      killer.once("close", status => {
        if (killerSettled || settled) return;
        killerSettled = true;
        if (killWatchdog) clearTimeout(killWatchdog);
        if (status === 0) settle(stoppedReport("process_tree", "SIGKILL"));
        else {
          child.kill("SIGKILL");
          termination = "unverified";
          killWatchdog = setTimeout(() => settle(stoppedReport("unverified", "SIGKILL")), 2500).unref();
        }
      });
      killWatchdog = setTimeout(() => {
        killer.kill("SIGKILL");
        fallback();
      }, 5000).unref();
    };
    const stop = (kind: "timeout" | "abort" | "overflow"): void => {
      if (timedOut || aborted || overflow || settled) return;
      if (kind === "timeout") timedOut = true;
      if (kind === "abort") aborted = true;
      if (kind === "overflow") overflow = true;
      if (process.platform === "win32") forceStop();
      else {
        child.kill("SIGTERM");
        termination = "single_process";
        escalationTimer = setTimeout(() => {
          if (!settled && child.exitCode === null && child.signalCode === null) forceStop();
        }, 1500).unref();
      }
    };
    const abort = (): void => stop("abort");
    const refreshInactivity = (): void => {
      if (inactivityTimeout === undefined || inactivityTimeout <= 0) return;
      if (inactivityTimer) clearTimeout(inactivityTimer);
      inactivityTimer = setTimeout(() => { inactivityTimedOut = true; stop("timeout"); }, inactivityTimeout);
    };
    const timer = setTimeout(() => stop("timeout"), Math.max(1, timeout));
    try { child = spawn(program, [...args], { ...spawnOptions, windowsHide: spawnOptions.windowsHide ?? true, stdio: ["ignore", "pipe", "pipe"] }); }
    catch (error) {
      const e = error as NodeJS.ErrnoException;
      settle({ ok: false, status: null, signal: null, code: e.code ?? "SPAWN", timedOut: false, refused: false, stdout, stderr, explanation: describeSpawnFailure({ error: e, status: null, signal: null }, program, cwd, env, where), corrections: [] });
      return;
    }
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
    refreshInactivity();
    const collect = (chunk: Buffer, target: "stdout" | "stderr"): void => {
      outputBytes += chunk.byteLength;
      refreshInactivity();
      if (outputBytes > maxOutputBytes) { if (!overflow) stop("overflow"); return; }
      if (target === "stdout") stdout += chunk.toString("utf8"); else stderr += chunk.toString("utf8");
    };
    child.stdout?.on("data", (chunk: Buffer) => collect(chunk, "stdout"));
    child.stderr?.on("data", (chunk: Buffer) => collect(chunk, "stderr"));
    child.on("error", (error) => {
      const e = error as NodeJS.ErrnoException;
      settle({ ok: false, status: null, signal: null, code: e.code ?? "SPAWN", timedOut, refused: false, stdout, stderr, explanation: describeSpawnFailure({ error: e, status: null, signal: null, stderr }, program, cwd, env, where), corrections: [] });
    });
    child.on("close", (status, exitSignal) => {
      const code = timedOut ? inactivityTimedOut ? "ETIMEDOUT_IDLE" : "ETIMEDOUT" : aborted ? "ABORT_ERR" : overflow ? "ENOBUFS" : "";
      const explanation = timedOut ? inactivityTimedOut ? `${where}: '${program}' produced no output for ${inactivityTimeout} ms and was terminated (overall limit ${timeout} ms).` : `${where}: '${program}' exceeded ${timeout} ms and was terminated.` : aborted ? `${where}: '${program}' was cancelled and terminated.` : overflow ? `${where}: '${program}' exceeded the ${maxOutputBytes}-byte output limit and was terminated.` : status === 0 ? "" : describeSpawnFailure({ status, signal: exitSignal, stderr }, program, cwd, env, where);
      settle({ ok: !code && status === 0 && exitSignal === null, status, signal: exitSignal, code, timedOut,
        ...(timedOut ? { timeoutKind: inactivityTimedOut ? "inactivity" as const : "overall" as const } : {}),
        ...(inactivityTimeout !== undefined ? { inactivityTimeoutMs: inactivityTimeout } : {}),
        refused: false, stdout, stderr, explanation, corrections: [], ...(termination ? { termination } : {}) });
    });
  });
}

/** Where `program` would be found: the absolute path, or null. Looks only at `env.PATH` (and PATHEXT on Windows). Never throws. */
export function resolveOnPath(program: string, env: NodeJS.ProcessEnv = process.env): string | null {
  try {
    if (typeof program !== "string" || program === "") return null;
    const exts = process.platform === "win32" ? ["", ...(env["PATHEXT"] ?? ".EXE;.CMD;.BAT").split(";").filter((e) => e !== "")] : [""];
    const candidates = isAbsolute(program) || program.includes("/") || program.includes("\\")
      ? [program]
      : (env["PATH"] ?? env["Path"] ?? "").split(delimiter).filter((d) => d !== "").map((d) => join(d, program));
    for (const c of candidates) for (const x of exts) {
      try { if (statSync(c + x).isFile()) return c + x; } catch { /* not at this location: keep looking */ }
    }
    return null;
  } catch (e) {
    logSwallowed("spawn.resolve_failed", e, { program: String(program).slice(0, 200) });
    return null;
  }
}

function isFolder(p: string): boolean {
  try { return existsSync(p) && statSync(p).isDirectory(); } catch { return false; }
}

function isFile(p: string): boolean {
  try { return statSync(p).isFile(); } catch { return false; }
}

/** Why a start was refused before it ran, or "" when the call is acceptable. */
export function checkSpawnInputs(program: unknown, args: unknown, cwd: unknown): string {
  if (typeof program !== "string" || program === "") return "no program name was given; pass the name or path of the program to run";
  if (program.length > SPAWN_LIMITS.program || program.includes("\0")) return "the program name is too long or contains a NUL character";
  if (!Array.isArray(args)) return "the argument list is not a list; pass an array of strings";
  if (args.length > SPAWN_LIMITS.args) return `${args.length} arguments were given; the limit is ${SPAWN_LIMITS.args}`;
  for (let i = 0; i < args.length; i++) {
    const a: unknown = args[i];
    if (typeof a !== "string") return `argument ${i} is a ${typeof a}, not text; convert it to a string before the call`;
    if (a.length > SPAWN_LIMITS.arg || a.includes("\0")) return `argument ${i} is longer than ${SPAWN_LIMITS.arg} characters or contains a NUL character`;
  }
  if (cwd !== undefined && (typeof cwd !== "string" || cwd === "")) return "the working folder is not a non-empty text path";
  if (typeof cwd === "string" && !isFolder(cwd)) return `the working folder '${cwd}' does not exist or is not a folder (Node reports this as ENOENT, the same code as a missing program); create it or pass an existing folder`;
  return "";
}

/** One sentence for a finished (or never-started) child. `where` names the step, for example "restoring packages". */
export function describeSpawnFailure(r: { error?: Error | undefined; status: number | null; signal: NodeJS.Signals | null; stderr?: string | Buffer | null }, program: string, cwd: string | undefined, env: NodeJS.ProcessEnv, where: string): string {
  const err = r.error as NodeJS.ErrnoException | undefined;
  const tail = (typeof r.stderr === "string" ? r.stderr : r.stderr ? r.stderr.toString("utf8") : "").trim().slice(-SPAWN_LIMITS.stderrTail);
  const tailText = tail === "" ? "" : ` Last error output: ${tail}`;
  if (err) {
    const code = err.code ?? "";
    if (code === "ETIMEDOUT") return `${where}: '${program}' did not finish in time and was stopped. Raise the time limit or find out why it is slow.${tailText}`;
    if (code === "ENOBUFS") return `${where}: '${program}' wrote more output than CDAS keeps and was stopped. Reduce its output or raise the output limit.${tailText}`;
    if (code === "ENOENT") {
      const found = resolveOnPath(program, env);
      const folderOk = cwd === undefined || isFolder(cwd);
      if (!folderOk) return `${where}: the working folder '${cwd}' does not exist (Node reports a missing folder as ENOENT, like a missing program). Create it or fix the path.`;
      if (found === null) return `${where}: the program '${program}' was not found on PATH (${(env["PATH"] ?? env["Path"] ?? "(unset)").slice(0, 400)}) or at its usual install folders. Install it, put it on PATH, or set the setting that names it.`;
      return `${where}: '${program}' resolves to ${found} but could not be started (ENOENT). If it is a script, its interpreter line may name a program that is missing.`;
    }
    if (code === "EACCES") return `${where}: '${program}' exists but is not allowed to run (EACCES). Check that it is executable and that the folder is not mounted no-exec.`;
    return `${where}: '${program}' could not be started (${code || errorText(err)}). ${errorText(err)}`;
  }
  if (r.signal) return `${where}: '${program}' was stopped by signal ${r.signal} (often a timeout, a memory limit or a manual stop).${tailText}`;
  if (r.status !== 0) return `${where}: '${program}' exited with status ${String(r.status)}.${tailText}`;
  return "";
}

const MAX_ATTEMPTS = 4;
const MAX_BUFFER_CAP = 1024 * 1024 * 1024;
const TRANSIENT = new Set(["EAGAIN", "EBUSY", "EMFILE", "ENFILE", "ETXTBSY"]);

/** Places a program is commonly installed when it is not on PATH. Only existing files are ever used. */
function fallbackLocations(program: string, env: NodeJS.ProcessEnv): string[] {
  const base = program.replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
  const win = process.platform === "win32";
  const pf = env["ProgramFiles"] ?? "C:\\Program Files";
  const dirs: string[] = [];
  if (base === "dotnet") dirs.push(...(env["DOTNET_ROOT"] ? [env["DOTNET_ROOT"]] : []), "/opt/dotnet", "/usr/share/dotnet", "/usr/lib/dotnet", join(pf, "dotnet"), join(homedir(), ".dotnet"));
  else if (base === "docker") dirs.push(join(pf, "Docker", "Docker", "resources", "bin"), "/usr/bin", "/usr/local/bin");
  else if (base === "git") dirs.push(join(pf, "Git", "cmd"), join(pf, "Git", "bin"), "/usr/bin", "/usr/local/bin");
  else if (base === "node" || base === "npm" || base === "npx") dirs.push(dirname(process.execPath));
  else dirs.push("/usr/bin", "/usr/local/bin", "/bin");
  const names = win ? [program, `${base}.exe`, `${base}.cmd`] : [program];
  const out: string[] = [];
  for (const d of dirs) for (const n of names) out.push(join(d, n));
  return out;
}

/** Waits without spinning the CPU; deterministic (no jitter). */
function pause(ms: number): void {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { /* cannot wait here: retry immediately */ }
}

type Opts = Omit<SpawnSyncOptionsWithStringEncoding, "encoding">;

/**
 * Runs a program synchronously, text output, never throws, and CORRECTS what it safely can, logging each correction:
 *   - program not on PATH            -> retried once at a known install location (an existing file only);
 *   - working folder missing         -> created when the caller says it owns the folder (`createCwd`), otherwise refused;
 *   - output over the buffer         -> retried with a 4x larger buffer, up to 1 GiB;
 *   - busy / out of handles (EAGAIN, EBUSY, EMFILE, ENFILE, ETXTBSY) -> retried after 200, 400, 800 ms;
 *   - timeout                        -> retried once with double the time, only when the caller says the program is safe to repeat (`retryOnTimeout`).
 * A non-zero exit is never retried: the program ran and answered. At most 4 attempts. A failure is logged once
 * (`<event>.failed`) with the sentence from describeSpawnFailure; each correction is logged as `<event>.corrected`.
 * `quietStatuses` lists expected non-zero exits that are not logged.
 */
export function checkedSpawnSync(event: string, where: string, program: string, args: readonly string[], options: Opts & { quietStatuses?: readonly number[]; createCwd?: boolean; retryOnTimeout?: boolean } = {}): SpawnReport {
  const commandStarted = systemClockNowMs();
  const { quietStatuses, createCwd, retryOnTimeout, ...base } = options;
  const corrections: string[] = [];
  const note = (what: string): void => { corrections.push(what); logSwallowed(`${event}.corrected`, new Error(`${where}: ${what}`), { program: String(program).slice(0, 200) }, "INFO"); };
  try {
    let exe = program;
    let opts: Opts = { ...base };
    const env = (opts.env ?? process.env) as NodeJS.ProcessEnv;
    const cwd = typeof opts.cwd === "string" ? opts.cwd : undefined;
    // Arguments can carry secrets even when they do not resemble KEY=value (for example an inline script or a URL token).
    defaultLogger.event("process.command.start", { event, program: String(program).slice(0, 200), args_count: args.length, cwd, timeout_ms: typeof opts.timeout === "number" ? opts.timeout : null, env_names: opts.env ? Object.keys(opts.env).sort() : undefined });
    if (createCwd === true && cwd !== undefined && cwd !== "" && !isFolder(cwd)) {
      try { mkdirSync(cwd, { recursive: true }); note(`the working folder '${cwd}' did not exist, so it was created`); } catch (e) { logSwallowed(`${event}.cwd_create_failed`, e, { cwd }, "ERROR"); }
    }
    const bad = checkSpawnInputs(exe, args, opts.cwd);
    if (bad !== "") {
      const explanation = `${where}: refused before starting. ${bad}.`;
      logSwallowed(`${event}.refused`, new Error(explanation), { program: String(program).slice(0, 200) }, "ERROR");
      defaultLogger.event("process.command.refused", { event, program: String(program).slice(0, 200), cwd, elapsed_ms: systemClockNowMs() - commandStarted, reason: bad }, "ERROR");
      return { ok: false, status: null, signal: null, code: "REFUSED", timedOut: false, refused: true, stdout: "", stderr: "", explanation, corrections };
    }
    let r = spawnSync(exe, [...args], { ...opts, encoding: "utf8", windowsHide: opts.windowsHide ?? true });
    for (let attempt = 1; attempt < MAX_ATTEMPTS; attempt++) {
      if (!r.error) break;
      const errCode = (r.error as NodeJS.ErrnoException).code ?? "";
      if (errCode === "ENOENT" && exe === program && resolveOnPath(exe, env) === null) {
        const alt = fallbackLocations(exe, env).find(isFile);
        if (alt === undefined) break;
        note(`'${program}' was not on PATH, so the copy found at ${alt} was used`);
        exe = alt;
      } else if (errCode === "ENOBUFS" && (opts.maxBuffer ?? 1024 * 1024) < MAX_BUFFER_CAP) {
        const next = Math.min((opts.maxBuffer ?? 1024 * 1024) * 4, MAX_BUFFER_CAP);
        note(`its output was larger than ${opts.maxBuffer ?? 1024 * 1024} bytes, so it was run again with a ${next}-byte buffer`);
        opts = { ...opts, maxBuffer: next };
      } else if (TRANSIENT.has(errCode)) {
        const wait = 100 * 2 ** attempt;
        note(`the system was busy (${errCode}), so it was run again after ${wait} ms`);
        pause(wait);
      } else if (errCode === "ETIMEDOUT" && retryOnTimeout === true && typeof opts.timeout === "number" && opts.timeout > 0 && opts.timeout < 3_600_000) {
        const next = Math.min(opts.timeout * 2, 3_600_000);
        note(`it did not finish in ${opts.timeout} ms, so it was run again with ${next} ms`);
        opts = { ...opts, timeout: next };
      } else break;
      r = spawnSync(exe, [...args], { ...opts, encoding: "utf8", windowsHide: opts.windowsHide ?? true });
    }
    const code = (r.error as NodeJS.ErrnoException | undefined)?.code ?? "";
    const stdout = typeof r.stdout === "string" ? r.stdout : "";
    const stderr = typeof r.stderr === "string" ? r.stderr : "";
    const ok = !r.error && r.signal === null && r.status === 0;
    const explanation = ok ? "" : describeSpawnFailure(r, exe, cwd, env, where);
    // Process output can contain credentials or reviewed file content. Return it to the caller, but never copy it into logger fields.
    defaultLogger.event(code === "ETIMEDOUT" ? "process.command.timeout" : ok ? "process.command.end" : "process.command.failed", { event, program: exe.slice(0, 200), args_count: args.length, cwd, elapsed_ms: systemClockNowMs() - commandStarted, timeout_ms: typeof opts.timeout === "number" ? opts.timeout : null, status: r.status, signal: r.signal, error_code: code || undefined, timed_out: code === "ETIMEDOUT", refused: false, stdout_bytes: Buffer.byteLength(stdout), stderr_bytes: Buffer.byteLength(stderr), failure_summary: ok ? undefined : code === "ETIMEDOUT" ? "process timeout" : code || `exit status ${String(r.status)}`, corrections }, ok ? "INFO" : "WARN");
    if (!ok && !(r.status !== null && !r.error && r.signal === null && quietStatuses?.includes(r.status))) {
      logSwallowed(`${event}.failed`, new Error("process failed; inspect the caller's bounded diagnostic result"), { program: exe.slice(0, 200), args: args.length, status: r.status, signal: r.signal, code, corrections: corrections.length }, r.error || r.signal ? "ERROR" : "WARN");
    }
    return { ok, status: r.status, signal: r.signal, code, timedOut: code === "ETIMEDOUT", refused: false, stdout, stderr, explanation, corrections };
  } catch (e) {
    const explanation = `${where}: starting '${String(program).slice(0, 200)}' threw before it ran. ${errorText(e)}`;
    defaultLogger.event("process.command.failed", { event, program: String(program).slice(0, 200), elapsed_ms: systemClockNowMs() - commandStarted, error_code: "THREW", explanation }, "ERROR");
    logSwallowed(`${event}.threw`, e, { program: String(program).slice(0, 200) }, "ERROR");
    return { ok: false, status: null, signal: null, code: "THREW", timedOut: false, refused: true, stdout: "", stderr: "", explanation, corrections };
  }
}
