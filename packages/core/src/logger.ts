/**
 * Diagnostic tracing enters CDAS only through an injected Logger, the same way time enters only through the
 * injected Clock (doc §54.3): packages never import a concrete log sink directly, since several of them
 * (runner, adversary, sensors, repo-intel, release, store) must not depend on packages/mcp, where the real
 * run-log file sink lives. Callers that don't care pass nothing and get noopLogger; packages/mcp wires the
 * real sink in at the one place allowed to depend on it.
 */
export type LogLevel = "DEBUG" | "INFO" | "WARN" | "ERROR";

export interface Logger {
  event(event: string, fields?: Record<string, unknown>, level?: LogLevel): void;
  containerOutput?(command: string, stdout: string, stderr: string): string | undefined;
}

export const noopLogger: Logger = { event: () => {} };

/**
 * CDAS only runs inside the MCP server, so there is one process-wide logger. packages/mcp installs the real run-log
 * sink once at startup (`setDefaultLogger(runLogLogger)`); every package then logs through `logSwallowed` / `defaultLogger`.
 * Until it is installed (and in tests that do not install one) events are dropped, never thrown.
 */
let current: Logger = noopLogger;

const MAX_EVENT_NAME = 80;
const MAX_FIELD_TEXT = 500;
const MAX_FIELDS = 30;
const EVENT_NAME_RE = /^[a-z][a-z0-9_.-]*$/;

/** Installs the process-wide logger. Anything that is not a Logger is rejected and the previous logger is kept. */
export function setDefaultLogger(logger: Logger): boolean {
  if (typeof logger !== "object" || logger === null || typeof logger.event !== "function") return false;
  current = logger;
  return true;
}

/** The installed logger (never null). Safe to call anywhere. */
export const defaultLogger: Logger = {
  event(event, fields, level) {
    try { current.event(event, fields, level); } catch { /* a logger must never stop a review; nothing else is safe to do with a failing logger */ }
  },
  containerOutput(command, stdout, stderr) {
    try { return current.containerOutput?.(command, redact(stdout), redact(stderr)); } catch { return undefined; }
  },
};

/** Secrets that must never reach a log line. The NVD key is read from the environment; packages/runner registers the one from nvd.env. */
const secrets = new Set<string>();
/** Registers a secret value so it is replaced with [redacted] in every logged text. Values shorter than 8 characters are ignored. */
export function registerSecret(value: unknown): void {
  if (typeof value === "string" && value.length >= 8 && value.length <= 512 && secrets.size < 20) secrets.add(value);
}
function redact(text: string): string {
  let out = text;
  const env = typeof process !== "undefined" ? process.env["NVD_API_KEY"] : undefined;
  for (const s of env && env.length >= 8 ? [env, ...secrets] : secrets) if (out.includes(s)) out = out.split(s).join("[redacted]");
  return out;
}

/** Turns any thrown value into short, bounded text for a log line (secrets removed). */
export function errorText(e: unknown): string {
  let text: string;
  try { text = e instanceof Error ? `${e.name}: ${e.message}` : String(e); } catch { text = "[unprintable error]"; }
  text = redact(text);
  return text.length > MAX_FIELD_TEXT ? `${text.slice(0, MAX_FIELD_TEXT)}...` : text;
}

/**
 * Use in a catch that carries on after an error. It logs what failed (`event`, a lowercase dotted name such as
 * `scanner_db.read_failed`), the error, and any small context fields, then returns so the caller can continue.
 * `level` is WARN by default; use INFO for an expected case (a file that is simply not there).
 */
export function logSwallowed(event: string, error: unknown, context: Record<string, unknown> = {}, level: LogLevel = "WARN"): void {
  const name = typeof event === "string" && event.length <= MAX_EVENT_NAME && EVENT_NAME_RE.test(event) ? event : "log.bad_event_name";
  const fields: Record<string, unknown> = {};
  if (typeof context === "object" && context !== null) {
    for (const [k, v] of Object.entries(context).slice(0, MAX_FIELDS)) {
      fields[k] = typeof v === "string" ? (redact(v).length > MAX_FIELD_TEXT ? `${redact(v).slice(0, MAX_FIELD_TEXT)}...` : redact(v)) : v;
    }
  }
  fields.error = errorText(error);
  if (name === "log.bad_event_name") fields.requested_event = String(event).slice(0, MAX_EVENT_NAME);
  // A catch inside a loop (one bad line of thousands) must not flood the run log: the first FULL_LOGS of an event are
  // logged, then every REPEAT_EVERY-th with how many were left out. Counting calls (not time) keeps this deterministic.
  const seen = (counts.get(name) ?? 0) + 1;
  if (counts.size < MAX_EVENT_KINDS || counts.has(name)) counts.set(name, seen);
  if (seen > FULL_LOGS) {
    if ((seen - FULL_LOGS) % REPEAT_EVERY !== 0) return;
    fields.repeated = `${seen} occurrences so far; ${seen - FULL_LOGS - Math.floor((seen - FULL_LOGS) / REPEAT_EVERY)} not logged`;
  }
  defaultLogger.event(name, fields, level === "DEBUG" || level === "INFO" || level === "ERROR" ? level : "WARN");
}

const FULL_LOGS = 25;
const REPEAT_EVERY = 100;
const MAX_EVENT_KINDS = 2000;
const counts = new Map<string, number>();

/** Test helper: forget the repeat counts so a test starts from zero. */
export function resetLogCounts(): void { counts.clear(); }
