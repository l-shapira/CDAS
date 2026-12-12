import { AsyncLocalStorage } from "node:async_hooks";
import { appendFileSync, existsSync, mkdirSync, readdirSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { setDefaultLogger, type Logger, systemClockNowMs, systemClock } from "@cdas/core";
import { resolveCacheRoot } from "./cache-root.js";
import { sanitizer } from "@cdas/dede";

/**
 * Run log: a plain-text record of what CDAS did and why, so a surprising result can be explained afterwards.
 * It is a diagnostic aid and never a gate: every failure here is swallowed and no review ever waits on it.
 *
 * Daily events hold diagnostic metadata. Docker transcripts store captured stdout and stderr separately,
 * with registered secrets redacted by the process-wide logger.
 */

export const LOG_MODES = ["on", "off"] as const;
export const LOG_KEEP_DAYS = 30;
/** One file per day; a day's file stops growing at this size (one line says so). */
export const LOG_MAX_FILE_BYTES = 20 * 1024 * 1024;
const MAX_VALUE = 400;
const MAX_REVIEW_EVENTS = 4_500;
const MAX_REVIEW_BYTES = 2 * 1024 * 1024;
const MAX_REVIEW_NODES = 160_000;

type Fields = Record<string, unknown>;
export type LogLevel = "DEBUG" | "INFO" | "WARN" | "ERROR";

let enabledFn: () => boolean = () => true;
let dirFn: () => string = () => defaultLogDir();
let broken = false;
let pruned = false;
const callStore = new AsyncLocalStorage<{ id: string; tool: string }>();
let callCounter = 0;
export interface ReviewLogState { reviewId: string; sequence: number; events: unknown[]; bytes: number; nodes: number; dropped: number; writeFailures: number; disabled: boolean; redacted: number; truncated: number }
const reviewLogStore = new AsyncLocalStorage<ReviewLogState>();
const reviewLogStates = new Map<string, ReviewLogState>();
const MAX_REVIEW_STATES = 128;
export function createReviewLog(reviewId: string): ReviewLogState {
  const existing = reviewLogStates.get(reviewId);
  if (existing) {
    reviewLogStates.delete(reviewId);
    reviewLogStates.set(reviewId, existing);
    return existing;
  }
  const state = { reviewId, sequence: 0, events: [], bytes: 0, nodes: 0, dropped: 0, writeFailures: 0, disabled: !runLogEnabled(), redacted: 0, truncated: 0 };
  reviewLogStates.set(reviewId, state);
  if (reviewLogStates.size > MAX_REVIEW_STATES) reviewLogStates.delete(reviewLogStates.keys().next().value!);
  return state;
}
export function withReviewLog<T>(state: ReviewLogState, fn: () => T): T { return reviewLogStore.run(state, fn); }
export function reviewLogSnapshot(reviewId: string) {
  const state = reviewLogStore.getStore();
  if (!state || state.reviewId !== reviewId) throw new Error("Diagnostic export requires current authorized review");
  return { schema: "cdas.review_diagnostics.v1", review_id: reviewId, completeness: state.disabled ? "disabled" as const : state.dropped || state.writeFailures || state.truncated ? "partial" as const : "complete" as const,
    dropped: state.dropped, write_failures: state.writeFailures, redacted: state.redacted, truncated: state.truncated, sequence: state.sequence, events: [...state.events] };
}
function logSanitizer() {
  return sanitizer({ secrets: Object.entries(process.env).filter(([k, v]) => /TOKEN|SECRET|PASSWORD|API_KEY|CONNECTION_STRING/i.test(k) && v && v.length >= 8).map(([, v]) => v!), maxStringLength: 16000, maxNodes: 10000 });
}

export function defaultLogDir(env: NodeJS.ProcessEnv = process.env): string {
  return join(resolveCacheRoot(env), "logs");
}

/** CDAS_RUN_LOG=off|on overrides the saved setting (same idea as CDAS_LOCAL_REVIEW). */
export function loggingEnabled(setting: "on" | "off", env: NodeJS.ProcessEnv = process.env): boolean {
  const o = env.CDAS_RUN_LOG?.toLowerCase();
  if (o === "off" || o === "0" || o === "false") return false;
  if (o === "on" || o === "1" || o === "true") return true;
  return setting !== "off";
}

export function configureRunLog(opts: { enabled?: () => boolean; dir?: () => string }): void {
  if (opts.enabled) enabledFn = opts.enabled;
  if (opts.dir) dirFn = opts.dir;
  broken = false;
  pruned = false;
}

export function runLogDirectory(): string { return dirFn(); }
export function runLogEnabled(): boolean { try { return enabledFn(); } catch { return true; } }

const HIDDEN_KEY = /(token|secret|passw|credential|api_?key|bearer)/i;

function renderValue(v: unknown): string {
  let s: string;
  if (typeof v === "string") s = v;
  else if (v === undefined) s = "undefined";
  else if (typeof v === "number" || typeof v === "boolean" || v === null) s = String(v);
  else { try { s = JSON.stringify(v) ?? String(v); } catch { s = "[unprintable]"; } }
  s = s.replace(/[\r\n]+/g, " ");
  if (s.length > MAX_VALUE) s = `${s.slice(0, MAX_VALUE)}...(+${s.length - MAX_VALUE} chars)`;
  return /[\s"=]/.test(s) || s === "" ? JSON.stringify(s) : s;
}

export function formatLine(level: LogLevel, event: string, fields: Fields, call: { id: string; tool: string } | undefined, now: Date = new Date(systemClock.nowIso())): string {
  const parts = [now.toISOString(), level.padEnd(5), call ? `c${call.id}` : "-", call ? call.tool : "-", event];
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) continue;
    parts.push(`${k}=${HIDDEN_KEY.test(k) ? "[hidden]" : renderValue(v)}`);
  }
  return parts.join(" ");
}

function prune(dir: string): void {
  if (pruned) return;
  pruned = true;
  try {
    const cutoff = systemClockNowMs() - LOG_KEEP_DAYS * 86_400_000;
    for (const name of readdirSync(dir)) {
    if (!/^\d{4}-\d{2}-\d{2}(?:\.log|-docker-[a-f0-9-]+\.json)$/.test(name)) continue;
      const p = join(dir, name);
      if (statSync(p).mtimeMs < cutoff) unlinkSync(p);
    }
  } catch { /* pruning is optional */ }
}

function write(line: string, now: Date): void {
  if (broken || !runLogEnabled()) return;
  try {
    const dir = dirFn();
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    prune(dir);
    const file = join(dir, `${now.toISOString().slice(0, 10)}.log`);
    const size = existsSync(file) ? statSync(file).size : 0;
    if (size > LOG_MAX_FILE_BYTES) { const scoped = reviewLogStore.getStore(); if (scoped) scoped.dropped++; return; }
    appendFileSync(file, `${line}\n${size + line.length > LOG_MAX_FILE_BYTES ? `${now.toISOString()} WARN  - - log.full the log for today reached ${LOG_MAX_FILE_BYTES} bytes, so later lines for today are not written\n` : ""}`, "utf8");
  } catch { broken = true; const scoped = reviewLogStore.getStore(); if (scoped) scoped.writeFailures++; }
}

/** Writes one event line, tied to the tool call it happens in when there is one. */
export function logEvent(event: string, fields: Fields = {}, level: LogLevel = "INFO"): void {
  try {
    const scoped = reviewLogStore.getStore();
    if (!runLogEnabled()) { if (scoped) scoped.disabled = true; return; }
    const now = new Date(systemClock.nowIso());
    const scrub = logSanitizer();
    const safeEvent = scrub.text(event), originalFields = JSON.parse(JSON.stringify(fields)) as Fields;
    const sanitizedFields = scrub.clean(originalFields);
    // Keep the established text-log field order; sanitization is not a format migration.
    const safeFields = Object.fromEntries(Object.keys(originalFields).map(key => { const safeKey = scrub.text(key); return [safeKey, sanitizedFields[safeKey]]; }));
    // Put the review identity in the durable text log as well as the structured
    // sidecar. This keeps cross-tool lifecycle events joinable in either view.
    if (scoped && !Object.prototype.hasOwnProperty.call(safeFields, "review_id")) safeFields.review_id = scoped.reviewId;
    if (scoped) {
      const record = { sequence: scoped.sequence++, review_id: scoped.reviewId, time: now.toISOString(), call: callStore.getStore() ?? null, level, event: safeEvent, fields: safeFields };
      const bytes = Buffer.byteLength(JSON.stringify(record));
      const countNodes = (value: unknown): number => 1 + (value && typeof value === "object" ? Object.values(value).reduce<number>((sum, child) => sum + countNodes(child), 0) : 0);
      const nodes = countNodes(record), privacy = scrub.report();
      scoped.redacted += privacy.redacted.length; scoped.truncated += privacy.truncated.length;
      if (scoped.bytes + bytes <= MAX_REVIEW_BYTES && scoped.nodes + nodes <= MAX_REVIEW_NODES && scoped.events.length < MAX_REVIEW_EVENTS) { scoped.events.push(record); scoped.bytes += bytes; scoped.nodes += nodes; } else scoped.dropped++;
      if (broken) scoped.writeFailures++;
    }
    write(formatLine(level, safeEvent, safeFields, callStore.getStore(), now), now);
  } catch { const scoped = reviewLogStore.getStore(); if (scoped) scoped.dropped++; }
}

/**
 * The real sink behind the injected `Logger` (`@cdas/core`): the only place allowed to hand that interface a
 * concrete implementation, since the packages that take a `Logger` parameter (runner, adversary, sensors,
 * repo-intel, release, store) must not depend on packages/mcp themselves. Pass this wherever those packages'
 * entry points accept a `logger`; everywhere else they default to `noopLogger`.
 */
export const runLogLogger: Logger = {
  event: (event, fields, level) => logEvent(event, fields, level),
  containerOutput(command, stdout, stderr) {
    if (!runLogEnabled() || (!stdout && !stderr)) return undefined;
    const now = new Date(systemClock.nowIso());
    const dir = runLogDirectory();
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      prune(dir);
      const file = join(dir, `${now.toISOString().slice(0, 10)}-docker-${randomUUID()}.json`);
      writeFileSync(file, JSON.stringify(logSanitizer().clean({ time: now.toISOString(), call: callStore.getStore() ?? null, command, stdout, stderr })), { mode: 0o600, flag: "wx" });
      return file;
    } catch (error) {
      logEvent("docker.transcript.write_failed", { command, error: error instanceof Error ? (error as NodeJS.ErrnoException).code ?? error.name : "unknown" }, "WARN");
      return undefined;
    }
  },
};

// Every package logs swallowed errors through the one process-wide logger; installing it here means any use of the mcp package has it.
if (!setDefaultLogger(runLogLogger)) process.stderr.write("cdas: could not install the run-log logger; errors in lower packages will not be logged.\n");

const PLAIN_ARGS = new Set(["root", "mode", "base", "head", "endpoint_id", "verdict", "path_prefix", "action", "family", "finding_id", "receipt_id"]);

/** Describes arguments without their content: short control values as they are, other text as its length. */
export function summarizeArgs(args: unknown): Fields {
  const out: Fields = {};
  if (typeof args !== "object" || args === null) return out;
  for (const [k, v] of Object.entries(args as Record<string, unknown>)) {
    if (typeof v === "boolean" || typeof v === "number") out[k] = v;
    else if (typeof v === "string") out[k] = PLAIN_ARGS.has(k) ? v : `<${v.length} chars>`;
    else if (Array.isArray(v)) out[k] = `<${v.length} items>`;
    else if (v !== undefined && v !== null) out[k] = "<object>";
  }
  return out;
}

/** Pulls the headline fields out of a tool's JSON answer so the log says what the answer was without copying it. */
export function summarizeResult(text: string): Fields {
  const out: Fields = { bytes: text.length };
  try {
    const j = JSON.parse(text) as Record<string, unknown>;
    for (const k of ["schema", "status", "verdict", "outcome", "decision"]) if (typeof j[k] === "string") out[k] = j[k];
    for (const k of ["reasons", "dependency_notes", "native_dependencies", "commands"]) if (Array.isArray(j[k])) out[`${k}_count`] = (j[k] as unknown[]).length;
  } catch { /* not JSON: bytes only */ }
  return out;
}

/** The plain-language reason from a failed answer: its `reasons` when it has them, otherwise the start of its text. */
export function failureReason(text: string): string {
  try {
    const j = JSON.parse(text) as { reasons?: unknown };
    if (Array.isArray(j.reasons) && j.reasons.length) return j.reasons.map(String).join("; ").slice(0, 300);
  } catch { /* not JSON */ }
  return text.slice(0, 300);
}

type ToolResult = { content?: Array<{ type: string; text?: string }>; isError?: boolean };

/** Runs a tool handler inside a logged call: start, end with duration and headline result, or the error. */
export async function loggedCall<T>(tool: string, args: unknown, fn: () => T | Promise<T>): Promise<T> {
  const id = `${process.pid}-${systemClockNowMs().toString(36)}-${(++callCounter).toString(36)}`;
  return callStore.run({ id, tool }, async () => {
    const t0 = systemClockNowMs();
    logEvent("call.start", summarizeArgs(args));
    try {
      const r = await fn();
      const tr = r as unknown as ToolResult;
      const text = tr?.content?.find((c) => c.type === "text")?.text ?? "";
      const failed = tr?.isError === true;
      logEvent("call.end", { ms: systemClockNowMs() - t0, ok: !failed, ...summarizeResult(text), ...(failed ? { why: failureReason(text) } : {}) }, failed ? "WARN" : "INFO");
      return r;
    } catch (e) {
      const err = e as Error;
      logEvent("call.error", { ms: systemClockNowMs() - t0, error: err?.message ?? String(e), at: (err?.stack ?? "").split("\n")[1]?.trim() }, "ERROR");
      throw e;
    }
  });
}
