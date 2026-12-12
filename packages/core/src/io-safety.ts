import { copyFileSync, cpSync, existsSync, mkdirSync, renameSync, rmSync, writeFileSync, type CopySyncOptions } from "node:fs";
import { dirname } from "node:path";
import { errorText } from "./logger.js";
import { logSwallowed } from "./logger.js";

/**
 * Shared CHECK / CORRECT / LOG layer for file operations and network downloads.
 *
 * File operations (copy, rename, write, directory copy):
 *   - CHECK:   the source exists before the call; the paths are non-empty text.
 *   - CORRECT: a missing destination folder is created; a file that is briefly locked or busy (EBUSY, EPERM, EACCES on Windows
 *              while a scanner or indexer holds it, EMFILE, ENFILE, EAGAIN) is retried after 100, 200, 400, 800 ms; a rename
 *              across drives (EXDEV) becomes copy then remove of the temporary file.
 *   - LOG:     every correction is `<event>.corrected` (INFO); a final failure is `<event>.failed` (ERROR) and is thrown as an Error
 *              that says what was being done, which path, why, and what to do.
 *
 * Downloads (`fetchWithRetry`): a timeout on every attempt; a network error or HTTP 408/425/429/500/502/503/504 is retried with
 * 500, 1000, 2000 ms pauses (Retry-After honored up to 10 s); any other HTTP status is returned to the caller untouched, because
 * a 404 or a redirect is an answer, not a fault. Redirect handling is the caller's choice and is passed through unchanged.
 */

const RETRY_CODES = new Set(["EBUSY", "EPERM", "EACCES", "EMFILE", "ENFILE", "EAGAIN", "ETXTBSY"]);
const FS_PAUSES_MS = [100, 200, 400, 800];

function pause(ms: number): void {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { /* cannot wait here: retry immediately */ }
}

function codeOf(e: unknown): string {
  return typeof e === "object" && e !== null && typeof (e as { code?: unknown }).code === "string" ? (e as { code: string }).code : "";
}

/** Plain-words reason and fix for a file-system error code. */
export function describeFsFailure(code: string, what: string, paths: readonly string[], detail: string): string {
  const p = paths.map((x) => `'${x}'`).join(" -> ");
  switch (code) {
    case "ENOENT": return `${what}: ${p} was not found (a source or a folder in the path is missing). Check the path and that the earlier step created it.`;
    case "ENOSPC": return `${what}: the disk is full while writing ${p}. Free space on that drive (CDAS cache and temp folders can be moved with CDAS_CACHE_ROOT) and run again.`;
    case "EACCES":
    case "EPERM": return `${what}: access to ${p} was refused after retries (${code}). Close programs that hold the file (virus scanner, indexer, editor) or fix the folder permissions.`;
    case "EBUSY": return `${what}: ${p} stayed locked by another program after retries. Close the program using it and run again.`;
    case "EEXIST": return `${what}: ${p} already exists and could not be replaced. Remove or rename the existing one.`;
    case "EISDIR": return `${what}: ${p} is a folder where a file was expected.`;
    case "ENOTDIR": return `${what}: part of ${p} is a file where a folder was expected.`;
    case "EMFILE":
    case "ENFILE": return `${what}: too many files are open (${code}) even after waiting. Close other programs or lower the parallel work and run again.`;
    case "ENAMETOOLONG": return `${what}: the path ${p} is too long for this system. Use a shorter cache folder (CDAS_CACHE_ROOT).`;
    default: return `${what}: ${p} failed (${code || "unknown error"}): ${detail.slice(0, 400)}`;
  }
}

/**
 * Runs one synchronous file-system operation with retry on transient errors and plain-words failure. `fix` may repair a
 * non-transient cause (for example create a missing folder) and returns true when the operation should be tried again.
 */
export function guardedFs<T>(event: string, what: string, paths: readonly string[], op: () => T, fix?: (code: string) => boolean): T {
  let last: unknown;
  let fixed = false;
  for (let attempt = 0; attempt <= FS_PAUSES_MS.length; attempt++) {
    try { return op(); } catch (e) {
      last = e;
      const code = codeOf(e);
      if (!fixed && fix !== undefined) {
        let repaired = false;
        try { repaired = fix(code); } catch (fe) { logSwallowed(`${event}.fix_failed`, fe, { code }, "WARN"); }
        if (repaired) { fixed = true; logSwallowed(`${event}.corrected`, new Error(`${what}: repaired ${code || "the problem"} and trying again`), {}, "INFO"); continue; }
      }
      const wait = FS_PAUSES_MS[attempt];
      if (RETRY_CODES.has(code) && wait !== undefined) {
        logSwallowed(`${event}.corrected`, new Error(`${what}: ${code}, waiting ${wait} ms and trying again`), {}, "INFO");
        pause(wait);
        continue;
      }
      break;
    }
  }
  const message = describeFsFailure(codeOf(last), what, paths, errorText(last));
  logSwallowed(`${event}.failed`, new Error(message), {}, "ERROR");
  throw new Error(message, { cause: last });
}

function checkPaths(event: string, what: string, paths: readonly unknown[]): void {
  for (const p of paths) {
    if (typeof p !== "string" || p === "" || p.includes("\0")) {
      const message = `${what}: a path was empty or not text (${typeof p}). The step before this one did not produce its file or folder name.`;
      logSwallowed(`${event}.refused`, new Error(message), {}, "ERROR");
      throw new Error(message);
    }
  }
}

function makeParent(dest: string): (code: string) => boolean {
  return (code) => {
    if (code !== "ENOENT") return false;
    const parent = dirname(dest);
    if (existsSync(parent)) return false;
    mkdirSync(parent, { recursive: true });
    return true;
  };
}

/** Renames `from` to `to` atomically; creates the destination folder, retries a locked file, and falls back to copy across drives. */
export function guardedRename(event: string, from: string, to: string): void {
  const what = "moving a finished file into place";
  checkPaths(event, what, [from, to]);
  if (!existsSync(from)) {
    const message = `${what}: the temporary file '${from}' does not exist, so there is nothing to move. The write before it failed or was removed.`;
    logSwallowed(`${event}.refused`, new Error(message), {}, "ERROR");
    throw new Error(message);
  }
  try {
    guardedFs(event, what, [from, to], () => renameSync(from, to), makeParent(to));
  } catch (e) {
    if (codeOf((e as { cause?: unknown }).cause) !== "EXDEV") throw e;
    guardedFs(event, what, [from, to], () => { copyFileSync(from, to); rmSync(from, { force: true }); }, makeParent(to));
    logSwallowed(`${event}.corrected`, new Error(`${what}: '${from}' and '${to}' are on different drives, so it was copied instead of renamed`), {}, "INFO");
  }
}

export function guardedCopyFile(event: string, from: string, to: string, options: { mode?: number } = {}): void {
  const what = "copying a file";
  checkPaths(event, what, [from, to]);
  guardedFs(event, what, [from, to], () => copyFileSync(from, to, options.mode), makeParent(to));
}

export function guardedCopyDir(event: string, from: string, to: string, options: CopySyncOptions = {}): void {
  const what = "copying a folder";
  checkPaths(event, what, [from, to]);
  if (!existsSync(from)) {
    const message = `${what}: the source folder '${from}' does not exist. The download or build that should have created it did not finish.`;
    logSwallowed(`${event}.refused`, new Error(message), {}, "ERROR");
    throw new Error(message);
  }
  guardedFs(event, what, [from, to], () => cpSync(from, to, { recursive: true, ...options }), makeParent(to));
}

export function guardedWriteFile(event: string, path: string, data: string | Uint8Array, options?: Parameters<typeof writeFileSync>[2]): void {
  const what = "writing a file";
  checkPaths(event, what, [path]);
  guardedFs(event, what, [path], () => writeFileSync(path, data, options), makeParent(path));
}

export function guardedMkdir(event: string, path: string): void {
  const what = "creating a folder";
  checkPaths(event, what, [path]);
  guardedFs(event, what, [path], () => { mkdirSync(path, { recursive: true }); });
}

// ---------------------------------------------------------------------------------------------------------------------------
// Network downloads

export interface FetchRetryOptions {
  /** Attempts in total (default 4). */
  attempts?: number;
  /** Time limit for each attempt (default 60 s). */
  timeoutMs?: number;
  /** Replaces global fetch (tests). */
  fetcher?: (url: string, init: RequestInit) => Promise<Response>;
  /** Replaces the pause (tests); receives milliseconds. */
  sleep?: (ms: number) => Promise<void>;
}

const RETRY_STATUSES = new Set([408, 425, 429, 500, 502, 503, 504]);
const NET_PAUSES_MS = [500, 1000, 2000];
const defaultSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** Plain-words reason and fix for a network error. */
export function describeFetchFailure(url: string, e: unknown, timeoutMs: number): string {
  const cause = typeof e === "object" && e !== null ? (e as { cause?: unknown }).cause : undefined;
  const code = codeOf(cause) || codeOf(e);
  const name = typeof e === "object" && e !== null ? String((e as { name?: unknown }).name ?? "") : "";
  let host = url;
  try { host = new URL(url).host; } catch { /* keep the raw text */ }
  if (name === "TimeoutError" || name === "AbortError") return `downloading from ${host}: no complete answer within ${timeoutMs} ms. Check the internet connection or a firewall, then run again.`;
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return `downloading from ${host}: the name could not be looked up (${code}). Check the internet connection and DNS.`;
  if (code === "ECONNREFUSED") return `downloading from ${host}: the server refused the connection. It may be down, or a firewall blocks it.`;
  if (code === "ECONNRESET" || code === "EPIPE") return `downloading from ${host}: the connection was cut (${code}). Run again; a proxy or flaky network may be the cause.`;
  if (code.startsWith("CERT_") || code.includes("SSL") || code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" || code === "DEPTH_ZERO_SELF_SIGNED_CERT") return `downloading from ${host}: the secure connection could not be verified (${code}). A proxy that re-signs traffic needs its certificate trusted; CDAS will not skip the check.`;
  return `downloading from ${host}: failed (${code || name || "network error"}): ${errorText(e).slice(0, 300)}`;
}

/**
 * fetch() with a time limit, retry of transient faults, and logging. Returns the Response (any status the caller should judge,
 * including 404 and redirects when `redirect` is "manual"). Throws an Error with the plain-words reason only when every attempt
 * failed at the network level or kept answering with a retryable status.
 */
export async function fetchWithRetry(event: string, url: string, init: RequestInit = {}, options: FetchRetryOptions = {}): Promise<Response> {
  const attempts = Math.max(1, Math.min(options.attempts ?? 4, 6));
  const timeoutMs = options.timeoutMs ?? 60_000;
  const doFetch = options.fetcher ?? ((u: string, i: RequestInit) => fetch(u, i));
  const sleep = options.sleep ?? defaultSleep;
  if (typeof url !== "string" || url === "") {
    const message = "downloading: no address was given. The step before this one did not produce a URL.";
    logSwallowed(`${event}.refused`, new Error(message), {}, "ERROR");
    throw new Error(message);
  }
  let lastMessage = "";
  let lastResponse: Response | null = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      const signal = init.signal ?? AbortSignal.timeout(timeoutMs);
      const res = await doFetch(url, { ...init, signal });
      if (!RETRY_STATUSES.has(res.status)) return res;
      lastResponse = res;
      lastMessage = `downloading from ${new URL(url).host}: the server answered ${res.status}. It is busy or failing; run again later if this keeps happening.`;
      if (attempt + 1 < attempts) {
        const ra = Number(res.headers.get("retry-after"));
        const wait = Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 10_000) : (NET_PAUSES_MS[attempt] ?? 2000);
        logSwallowed(`${event}.corrected`, new Error(`${lastMessage} Waiting ${wait} ms and trying again (attempt ${attempt + 2} of ${attempts}).`), {}, "INFO");
        await res.arrayBuffer().catch((e: unknown) => { logSwallowed(`${event}.drain_failed`, e, {}, "INFO"); });
        await sleep(wait);
      }
    } catch (e) {
      lastMessage = describeFetchFailure(url, e, timeoutMs);
      if (attempt + 1 < attempts && init.signal === undefined) {
        const wait = NET_PAUSES_MS[attempt] ?? 2000;
        logSwallowed(`${event}.corrected`, new Error(`${lastMessage} Waiting ${wait} ms and trying again (attempt ${attempt + 2} of ${attempts}).`), {}, "INFO");
        await sleep(wait);
      } else break;
    }
  }
  // Out of attempts. A retryable HTTP status is still an answer the caller can read (it may want the body), so return it.
  logSwallowed(`${event}.failed`, new Error(lastMessage), {}, "ERROR");
  if (lastResponse !== null) return lastResponse;
  throw new Error(lastMessage);
}
