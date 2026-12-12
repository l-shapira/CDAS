import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { resolveCacheRoot } from "./cache-root.js";
import { logEvent } from "./run-log.js";
import { z } from "zod";
import { canonicalJson, EvidenceOutcomeSchema, logSwallowed, readJsonBounded, sha256Hex, systemClock, type EvidenceOutcome } from "@cdas/core";

/**
 * One `cdas_test` run per project at a time, and a run id that every result of that run carries.
 *
 * The lock is a small file in the project's report-run folder, not only an in-memory map: two overlapping runs on seo-mcp came from
 * different server processes (a reconnect starts a new process while the earlier container work is still going), so memory alone
 * would not have seen the other run. A lock whose process no longer exists is stale and is taken over.
 */

export interface RunIdentity {
  /** Identity of the source binding observed at review start; descriptive only. */
  source_binding_digest: string | null;
  findings_path?: string;
  dede_export_digest: string | null;
  /** Selected review scope and policy identities; these do not constrain dependency or tool versions. */
  scope_identity: string | null;
  policy_identity: string | null;
  config_identity: string;
  host_environment: { os: string; architecture: string; node_runtime: string };
  requested_scope: string[];
  build_id?: string;
  dede_artifact?: import("./build-id.js").DedeArtifactIdentity | null;
  environment_discovery_digest?: string | null;
}
export interface RunInfo { run_id: string; started_at: string; pid: number; identity?: RunIdentity }
export type RunTerminalStatus = "COMPLETED" | "ERROR";
export type ScopeCompletionStatus = "COMPLETED" | "COMPLETED_WITH_FINDINGS" | "INCOMPLETE" | "ERROR" | "REFUSED" | "NOT_RUN";
export interface RunScopeResult {
  item: string; status: EvidenceOutcome; completion_status: ScopeCompletionStatus; reason: string; recorded_at: string;
  source_binding_digest?: string | null; dede_export_digest?: string | null; scope_identity?: string | null; policy_identity?: string | null;
}
export interface RunRecord extends RunInfo {
  schema: "cdas.execution_run.v1";
  status: "RUNNING" | RunTerminalStatus;
  ended_at: string | null;
  report_path: string | null;
  report_error: string | null;
  results: RunScopeResult[];
}
const RunIdentitySchema = z.object({
  build_id: z.string().optional(), environment_discovery_digest: z.string().nullable().optional(),
  dede_artifact: z.object({ version: z.string(), distribution_sha256: z.string().regex(/^[a-f0-9]{64}$/) }).nullable().optional(),
  findings_path: z.string().optional(),
  source_binding_digest: z.string().nullable(), dede_export_digest: z.string().nullable(), scope_identity: z.string().nullable(),
  policy_identity: z.string().nullable(), config_identity: z.string().regex(/^[0-9a-f]{64}$/),
  host_environment: z.object({ os: z.string().min(1), architecture: z.string().min(1), node_runtime: z.string().min(1) }), requested_scope: z.array(z.string().min(1)),
});
const RunRecordSchema = z.object({
  schema: z.literal("cdas.execution_run.v1"), run_id: z.string().min(1), started_at: z.string(), pid: z.number().int().positive(),
  identity: RunIdentitySchema.optional(), status: z.enum(["RUNNING", "COMPLETED", "ERROR"]), ended_at: z.string().nullable(),
  report_path: z.string().nullable(), report_error: z.string().nullable(),
  results: z.array(z.object({ item: z.string().min(1), status: EvidenceOutcomeSchema,
    completion_status: z.enum(["COMPLETED", "COMPLETED_WITH_FINDINGS", "INCOMPLETE", "ERROR", "REFUSED", "NOT_RUN"]), reason: z.string(), recorded_at: z.string(),
    source_binding_digest: z.string().nullable().optional(), dede_export_digest: z.string().nullable().optional(), scope_identity: z.string().nullable().optional(), policy_identity: z.string().nullable().optional() })),
});
const normalize = (root: string): string => resolve(root).toLowerCase();

/** The project's report-run folder (current report results, sweep record, and independent run records). */
export function runDirFor(root: string): string {
  const dir = join(resolveCacheRoot(), "report-runs", createHash("sha256").update(normalize(root)).digest("hex").slice(0, 16));
  mkdirSync(dir, { recursive: true });
  return dir;
}

const active = new Map<string, RunInfo>();
const LOCK_FILE = "run.lock.json";
const STATE_FILE = "run-state.json";
const RUNS_DIR = "runs";

function runArtifactDir(root: string, runId: string): string { return join(runDirFor(root), RUNS_DIR, runId); }

function writeRunRecord(root: string, record: RunRecord): void {
  const validated = RunRecordSchema.parse(record);
  const dir = runArtifactDir(root, record.run_id);
  mkdirSync(dir, { recursive: true });
  const tmp = join(dir, `.run-${process.pid}-${randomBytes(4).toString("hex")}.tmp`);
  writeFileSync(tmp, `${canonicalJson(validated)}\n`, { flag: "wx" });
  renameSync(tmp, join(dir, "run.json"));
}

function appendRunEvent(root: string, runId: string, kind: string, data: object): void {
  const dir = runArtifactDir(root, runId);
  mkdirSync(dir, { recursive: true });
  const file = join(dir, "events.jsonl");
  let seq = 0, previous = "0".repeat(64);
  try {
    const lines = readFileSync(file, "utf8").trimEnd().split("\n").filter(Boolean);
    let expectedPrevious = "0".repeat(64);
    for (let i = 0; i < lines.length; i++) {
      const event = JSON.parse(lines[i]!) as Record<string, unknown> & { seq?: number; previous?: string; hash?: string };
      const body = { ...event };
      delete body.hash;
      if (event.seq !== i || event.previous !== expectedPrevious || event.hash !== sha256Hex(canonicalJson(body))) throw new Error(`Run event history is invalid at sequence ${i}`);
      expectedPrevious = String(event.hash);
    }
    if (lines.length) { seq = lines.length; previous = expectedPrevious; }
  } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  const body = { schema: "cdas.run_event.v1", run_id: runId, seq, previous, at: systemClock.nowIso(), kind, data };
  const event = { ...body, hash: sha256Hex(canonicalJson(body)) };
  appendFileSync(file, `${canonicalJson(event)}\n`, { flag: "a" });
}

function readRunRecord(root: string, runId: string): RunRecord | null {
  try {
    const raw = readJsonBounded(join(runArtifactDir(root, runId), "run.json")) as RunRecord & {
      identity?: RunIdentity & { source_snapshot_id?: string | null };
      results: Array<RunScopeResult & { source_snapshot_id?: string | null }>;
    };
    const migrate = (row: { source_binding_digest?: string | null; source_snapshot_id?: string | null }) => {
      if (row.source_binding_digest === undefined && row.source_snapshot_id !== undefined) row.source_binding_digest = row.source_snapshot_id;
    };
    if (raw.identity) migrate(raw.identity);
    if (Array.isArray(raw.results)) raw.results.forEach(migrate);
    return RunRecordSchema.parse(raw) as unknown as RunRecord;
  }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") logEvent("run_state.record_read_failed", { run_id: runId, error: e instanceof Error ? e.message : String(e) }, "WARN"); return null; }
}

/** Persist one terminal evidence outcome for a requested scope item. Unknown outcomes are rejected by callers, never defaulted to PASS. */
export type ScopeProvenance = Pick<RunIdentity, "source_binding_digest" | "dede_export_digest" | "scope_identity" | "policy_identity">;
export function recordRunOutcome(root: string, runId: string, item: string, status: EvidenceOutcome, completionStatus: ScopeCompletionStatus, reason: string, provenance?: ScopeProvenance): void {
  status = EvidenceOutcomeSchema.parse(status);
  const record = readRunRecord(root, runId);
  if (!record || record.ended_at !== null) return;
  const row: RunScopeResult = { item, status, completion_status: completionStatus, reason, recorded_at: systemClock.nowIso(), ...(provenance ?? {}) };
  appendRunEvent(root, runId, "SCOPE_RESULT", row);
  const results = [...record.results.filter(result => result.item !== item), row].sort((a, b) => a.item.localeCompare(b.item));
  writeRunRecord(root, { ...record, results });
}

export function recordRunReport(root: string, runId: string, path: string | null, error?: string): void {
  const record = readRunRecord(root, runId);
  if (!record) return;
  appendRunEvent(root, runId, path ? "REPORT_WRITTEN" : "REPORT_FAILED", path ? { path } : { error: error ?? "report path unavailable" });
  writeRunRecord(root, { ...record, status: path || record.ended_at === null ? record.status : "ERROR", report_path: path ?? record.report_path, report_error: path ? null : error ?? "report path unavailable" });
}

export function newRunId(now: Date = new Date(systemClock.nowIso())): string {
  return `${now.toISOString().replace(/[-:.TZ]/g, "").slice(0, 14)}-${randomBytes(3).toString("hex")}`;
}

const pidAlive = (pid: number): boolean => {
  try { process.kill(pid, 0); return true; } catch (e) { logSwallowed("run_state.pid_alive_failed", e); return (e as NodeJS.ErrnoException).code === "EPERM"; }
};

function readJson<T>(path: string): T | null {
  try { return readJsonBounded(path) as T; }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") logEvent("run_state.unreadable", { path, error: e instanceof Error ? e.message : String(e) }, "WARN"); return null; }
}

const isRunInfo = (v: unknown): v is RunInfo => typeof v === "object" && v !== null && typeof (v as RunInfo).run_id === "string" && typeof (v as RunInfo).pid === "number" && typeof (v as RunInfo).started_at === "string";

export type BeginResult = { ok: true; run: RunInfo } | { ok: false; existing: RunInfo };

/** Takes the project's run lock, or says which run holds it. `alive` is injectable for tests. */
export function beginRun(root: string, alive: (pid: number) => boolean = pidAlive, identity?: RunIdentity): BeginResult {
  const key = normalize(root);
  const mem = active.get(key);
  if (mem) return { ok: false, existing: mem };
  const dir = runDirFor(root);
  const lockPath = join(dir, LOCK_FILE);
  const held = readJson<unknown>(lockPath);
  if (isRunInfo(held)) {
    if (held.pid !== process.pid && alive(held.pid)) return { ok: false, existing: held };
    logEvent("run_state.stale_lock_taken", { run_id: held.run_id, pid: held.pid }, "WARN");
  }
  const run: RunInfo = { run_id: newRunId(), started_at: systemClock.nowIso(), pid: process.pid, ...(identity ? { identity } : {}) };
  writeFileSync(lockPath, JSON.stringify(run), "utf8");
  writeFileSync(join(dir, STATE_FILE), JSON.stringify(run), "utf8");
  const results: RunScopeResult[] = (identity?.requested_scope ?? []).map(item => {
    const result: RunScopeResult = { item, status: "NOT_TESTED", completion_status: "NOT_RUN", reason: "This requested scope item has not produced a terminal result yet.", recorded_at: run.started_at };
    if (identity) {
      result.source_binding_digest = identity.source_binding_digest;
      result.dede_export_digest = identity.dede_export_digest;
      result.scope_identity = identity.scope_identity;
      result.policy_identity = identity.policy_identity;
    }
    return result;
  });
  const record: RunRecord = { ...run, schema: "cdas.execution_run.v1", status: "RUNNING", ended_at: null, report_path: null, report_error: null, results };
  writeRunRecord(root, record);
  appendRunEvent(root, run.run_id, "RUN_STARTED", { started_at: run.started_at, identity: identity ?? null });
  active.set(key, run);
  return { ok: true, run };
}

/** Releases the lock. Safe to call twice. The lock file is emptied (not deleted); an empty lock reads as free. */
export function endRun(root: string, run: RunInfo, status: RunTerminalStatus = "COMPLETED"): void {
  const key = normalize(root);
  if (active.get(key)?.run_id === run.run_id) active.delete(key);
  try {
    const record = readRunRecord(root, run.run_id);
    if (record && record.ended_at === null) {
      const endedAt = systemClock.nowIso();
      const finalStatus = record.report_error ? "ERROR" : status;
      const pendingReason = "This requested scope item has not produced a terminal result yet.";
      const results = record.results.map((result) => result.completion_status === "NOT_RUN" && result.reason === pendingReason
        ? { ...result, status: "NOT_TESTED" as const, reason: "The run ended before this requested scope item produced a result.", recorded_at: endedAt }
        : result);
      for (const result of results) {
        if (record.results.find((prior) => prior.item === result.item)?.reason === pendingReason) {
          appendRunEvent(root, run.run_id, "SCOPE_RESULT", result);
        }
      }
      appendRunEvent(root, run.run_id, "RUN_FINISHED", { status: finalStatus, ended_at: endedAt });
      writeRunRecord(root, { ...record, results, status: finalStatus, ended_at: endedAt });
    }
    const lockPath = join(runDirFor(root), LOCK_FILE);
    const held = readJson<unknown>(lockPath);
    if (isRunInfo(held) && held.run_id === run.run_id) writeFileSync(lockPath, "{}", "utf8");
  } catch (e) { logEvent("run_state.release_failed", { error: e instanceof Error ? e.message : String(e) }, "WARN"); }
}

/** Read-only access to a durable run record and its hash-chained event history. */
export function runRecord(root: string, runId: string): RunRecord | null {
  const record = readRunRecord(root, runId);
  if (!record) return null;
  const file = join(runArtifactDir(root, runId), "events.jsonl");
  try {
    let previous = "0".repeat(64);
    const lines = readFileSync(file, "utf8").trimEnd().split("\n").filter(Boolean);
    for (let i = 0; i < lines.length; i++) {
      const event = JSON.parse(lines[i]!) as Record<string, unknown> & { schema?: string; run_id?: string; seq?: number; previous?: string; hash?: string };
      const body = { ...event };
      delete body.hash;
      if (event.schema !== "cdas.run_event.v1" || event.run_id !== runId || event.seq !== i || event.previous !== previous || event.hash !== sha256Hex(canonicalJson(body)))
        throw new Error(`Run event history is invalid at sequence ${i}`);
      previous = String(event.hash);
    }
    return record;
  } catch (e) { throw new Error(`Unable to validate run ${runId} event history: ${e instanceof Error ? e.message : String(e)}`); }
}

export const activeRun = (root: string): RunInfo | undefined => active.get(normalize(root));
/** The most recent cdas_test run for this project, started by any process. */
