import { isAbsolute, relative, sep } from "node:path";
import type { ProcessResult } from "./runner.js";

/** Shared, deterministic classification helpers for adapters. */

export function firstLine(text: string): string {
  const l = text.split(/\r?\n/).map((s) => s.trim()).find((s) => s.length > 0) ?? "";
  return l.length > 200 ? `${l.slice(0, 200)}…` : l;
}

/** Root-relative posix path, or null when `abs` is outside `root`. */
export function relPath(root: string, abs: string): string | null {
  const rel = relative(root, abs);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) return null;
  return rel.split(sep).join("/");
}

/**
 * Process-level reasons the output cannot be trusted. Empty means: exited with an expected code and the process
 * tree was verifiably clean. Stderr is NOT a reason by itself (user decision 2026-10-09): it is captured, hashed and
 * reported (see stderrNote), and status comes from exit codes, machine-readable output and adapter rules.
 */
export function processTrust(tool: string, exec: ProcessResult, expectedExit: readonly number[], timeoutMs: number): string[] {
  const c = exec.containment;
  const cleanup: string[] =
    c === null ? [] :
    !c.verified ? [`${tool} process-tree cleanup not verified (${c.method}, ${c.trigger}): ${c.detail}`] :
    c.trigger === "EXIT" && c.descendants > 0 ? [`${tool} left ${c.descendants} background process(es) running after exit; terminated (${c.method})`] :
    [];
  const exit = exitTrust(tool, exec, expectedExit, timeoutMs);
  return [...exit, ...cleanup];
}

/** Visible, status-neutral record of stderr content. */
export function stderrNote(tool: string, exec: ProcessResult): string[] {
  if (exec.stderr.length === 0) return [];
  return [`${tool} stderr (${Buffer.byteLength(exec.stderr)} bytes, not used for status): ${firstLine(exec.stderr) || "whitespace only"}`];
}

function exitTrust(tool: string, exec: ProcessResult, expectedExit: readonly number[], timeoutMs: number): string[] {
  switch (exec.outcome) {
    case "TIMEOUT": return [`${tool} timed out after ${timeoutMs} ms and was killed`];
    case "OUTPUT_LIMIT": return [`${tool} exceeded the output limit and was killed; output not used`];
    case "SPAWN_ERROR": return [`${tool} could not be started: ${exec.error ?? "unknown error"}`];
    case "SIGNALED": return [`${tool} was terminated by signal ${exec.signal ?? "unknown"}`];
    case "EXITED": break;
  }
  if (exec.exit_code === null || !expectedExit.includes(exec.exit_code))
    return [`${tool} exited ${exec.exit_code ?? "null"} (tool error, expected ${expectedExit.join("/")}): ${firstLine(exec.stderr) || "no stderr"}`];
  return [];
}
