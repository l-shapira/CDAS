import { appendFileSync } from "node:fs";
import { logSwallowed } from "@cdas/core";

/**
 * Central record of tests that did not run, each with ONE identifiable reason. These stay distinct and none of them is ever a PASS:
 *  NOT_TESTED:    DOCKER_UNAVAILABLE (no docker program), DOCKER_NOT_READY (program found, daemon did not answer), INTEGRATION_DISABLED (CDAS_INTEGRATION is not 1).
 *  NOT_PERFORMED: DOCKER_CHECK_ERROR (the look-up for Docker failed), DOCKER_INFO_FAILED (the daemon answered but `docker info` then failed).
 */
export type NotTestedReason = "DOCKER_UNAVAILABLE" | "DOCKER_NOT_READY" | "INTEGRATION_DISABLED" | "DOCKER_CHECK_ERROR" | "DOCKER_INFO_FAILED";
export type NotTestedCategory = "NOT_TESTED" | "NOT_PERFORMED";
export interface NotTestedRecord { category: NotTestedCategory; reason: NotTestedReason; file: string; detail: string }

const NOT_PERFORMED: ReadonlySet<NotTestedReason> = new Set(["DOCKER_CHECK_ERROR", "DOCKER_INFO_FAILED"]);
export const categoryOf = (reason: NotTestedReason): NotTestedCategory => (NOT_PERFORMED.has(reason) ? "NOT_PERFORMED" : "NOT_TESTED");
/** Name of the environment variable that holds the path of the JSON-lines file the records are appended to. */
export const NOT_TESTED_FILE_ENV = "CDAS_NOT_TESTED_FILE";

const seen = new Set<string>();
export function clearNotTestedSeen(): void { seen.clear(); }

/** The test file being run: the vitest worker's file when there is one, else the first test file named in the stack, else "(unknown)". */
export function currentTestFile(stack: string | undefined = new Error().stack): string {
  try {
    const w = (globalThis as { __vitest_worker__?: { filepath?: unknown } }).__vitest_worker__;
    if (typeof w?.filepath === "string" && w.filepath !== "") return w.filepath.replace(/\\/g, "/");
    const m = /(?:^|[^A-Za-z0-9_.-])((?:[A-Za-z]:)?[^\s()'"]*?packages\/[^/\s)'"]+\/tests?\/[^\s):'"]+?\.test\.ts)/.exec((stack ?? "").replace(/\\/g, "/"));
    return m?.[1] ?? "(unknown)";
  } catch (e) {
    logSwallowed("not_tested.file_unknown", e);
    return "(unknown)";
  }
}

/** Records one reason for one file, once per process. Prints one stable line and appends one JSON line to the file named by CDAS_NOT_TESTED_FILE. Never throws. */
export function recordNotTested(r: { reason: NotTestedReason; detail: string; file?: string }): NotTestedRecord {
  const rec: NotTestedRecord = { category: categoryOf(r.reason), reason: r.reason, file: r.file ?? currentTestFile(), detail: r.detail.replace(/\s+/g, " ").slice(0, 300) };
  try {
    const key = `${rec.reason}|${rec.file}`;
    if (seen.has(key)) return rec;
    seen.add(key);
    console.warn(`${rec.category} reason=${rec.reason} file=${rec.file} detail=${rec.detail}`);
    const path = process.env[NOT_TESTED_FILE_ENV];
    if (path !== undefined && path !== "") appendFileSync(path, `${JSON.stringify(rec)}\n`, "utf8");
  } catch (e) {
    logSwallowed("not_tested.record_failed", e, { reason: r.reason });
  }
  return rec;
}
