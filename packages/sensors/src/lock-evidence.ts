/**
 * Dependency evidence per project (Stage 11 discovery, user decisions 2026-10-22). Five facts are kept apart and never collapse into
 * one boolean:
 *
 * - declaration: the files that declare the project's dependencies were found and bound to the source snapshot (or why not);
 * - lockfile + status: whether a lockfile is PROVEN to belong to the project (COVERED / MISSING / UNSUPPORTED / AMBIGUOUS /
 *   MALFORMED) — the status describes only this link;
 * - lockParsed: whether a completed scanner processed the file it takes resolved versions from (filled after the scans);
 * - graph: whether the lock shows the dependency graph resolved for the project: RESOLVED only when every declared dependency is
 *   locked and every locked package's dependency edges point to locked packages (Go: go >= 1.17 and a go.sum checksum for every
 *   requirement). Formats with no edges stay INCONCLUSIVE.
 *
 * These are code-review evidence requirements: they say what CDAS established and what remains unknown, never that a repository
 * passes or fails a dependency audit. Gate A accepts a project only when status is COVERED, the lock was parsed and the graph is
 * RESOLVED; each other fact is its own named gap.
 */

import type { DeclaredConstraint } from "./lock-constraints.js";
import { logSwallowed } from "@cdas/core";

export type LockCoverageStatus ="COVERED" | "MISSING" | "UNSUPPORTED" | "AMBIGUOUS" | "MALFORMED";
export type GraphStatus = "RESOLVED" | "INCONCLUSIVE" | "UNSUPPORTED" | "MISSING" | "MALFORMED";
export type LockParseStatus = "PARSED" | "NOT_PARSED" | "NOT_APPLICABLE" | "PENDING";

export interface DeclarationEvidence {
  status: "BOUND" | "MALFORMED";
  /** Every bound file that contributes declarations (manifest, central version files, catalogs, settings), sorted. */
  files: string[];
  /** Declared dependency names, sorted; null when they cannot be read statically (build scripts are code). */
  dependencies: string[] | null;
  /**
   * Each declared constraint as written, classified by the format's rules, with its source (lock-constraints.ts); null when the
   * declarations cannot be read statically. A pin here is a declaration only, never lock or graph evidence.
   */
  constraints: DeclaredConstraint[] | null;
  reason: string;
}

/**
 * A manifest that declares no dependencies requiring resolution, as far as CDAS's discovery for its format can read (user decision
 * 2026-10-22): recorded, never silently dropped, and never a gap; it needs no lockfile.
 */
export interface NoDeclarationRecord {
  manifest: string;
  ecosystem: string;
  /** Bound files examined, sorted. */
  files: string[];
  /** What was read, and the limits of that reading for this format. */
  reason: string;
}

export interface LockParseEvidence {
  status: LockParseStatus;
  /** The file scanners take resolved versions from (the lock; go.mod for Go). */
  file: string | null;
  /** Completed scanners that reported parsing it. */
  by: string[];
  reason: string;
}

export interface GraphEvidence {
  status: GraphStatus;
  reason: string;
}

export interface LockCoverage {
  manifest: string;
  ecosystem: string;
  declaration: DeclarationEvidence;
  /** The lockfile that covers the project (COVERED) or that was examined. */
  lockfile: string | null;
  status: LockCoverageStatus;
  reason: string;
  /** Every file the decision rests on, sorted. */
  paths: string[];
  lockParsed: LockParseEvidence;
  graph: GraphEvidence;
}

export type BoundReader = (path: string) => { text: string } | { problem: string };

export interface AssessCtx {
  files: readonly string[];
  present: ReadonlySet<string>;
  read: BoundReader;
}

export const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
export const dirOf = (p: string): string => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
export const join = (d: string, f: string): string => (d === "" ? f : `${d}/${f}`);
/** Proper ancestors of a directory, nearest first, ending with the root "". */
export const ancestors = (d: string): string[] => {
  const out: string[] = [];
  while (d !== "") {
    d = dirOf(d);
    out.push(d);
  }
  return out;
};
/** `d` relative to ancestor `a` ("" when equal). */
export const relTo = (a: string, d: string): string => (a === "" ? d : d === a ? "" : d.slice(a.length + 1));
export const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();

export function filesIn(ctx: AssessCtx, dir: string, re: RegExp): string[] {
  return ctx.files.filter((f) => dirOf(f) === dir && re.test(base(f))).sort();
}

export function parseJson(text: string): Record<string, unknown> | null {
  try {
    const j = JSON.parse(text) as unknown;
    return isRecord(j) ? j : null;
  } catch (e) { logSwallowed("lock_evidence.parse_json_failed", e, {}, "INFO");
    return null;
  }
}

export const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Graph fact for a project whose lock link is not COVERED: nothing about its graph can be shown. */
export function graphWithoutLink(status: LockCoverageStatus): GraphEvidence {
  const why = "no lockfile is proven to belong to this project";
  switch (status) {
    case "MISSING": return { status: "MISSING", reason: why };
    case "UNSUPPORTED": return { status: "UNSUPPORTED", reason: why };
    case "MALFORMED": return { status: "MALFORMED", reason: why };
    default: return { status: "INCONCLUSIVE", reason: why };
  }
}

export const PENDING_PARSE: LockParseEvidence = { status: "PENDING", file: null, by: [], reason: "scanner parse evidence is attached after the scans" };

/** The file a scanner must parse for the project's resolved versions. */
export function scannerInventoryFile(c: Pick<LockCoverage, "ecosystem" | "manifest" | "lockfile">): string | null {
  return c.ecosystem === "go" ? c.manifest : c.lockfile;
}

/**
 * Attach parse evidence (tool id -> files it reported parsing, completed runs only). Pure; returns new objects. Only a lock proven to
 * belong to the project (COVERED) can carry it: a scanner parsing some other lock (a parent's, a sibling's) says nothing about this one.
 */
export function withParseEvidence(cov: readonly LockCoverage[], parsedBy: ReadonlyMap<string, readonly string[]>): LockCoverage[] {
  return cov.map((c) => {
    const file = scannerInventoryFile(c);
    if (c.status !== "COVERED") return { ...c, lockParsed: { status: "NOT_APPLICABLE", file: null, by: [], reason: `no lockfile is proven to belong to this project (${c.status}); a scanner parsing another file is not evidence for it` } };
    if (file === null) return { ...c, lockParsed: { status: "NOT_APPLICABLE", file: null, by: [], reason: "no lockfile is associated with this project" } };
    const by = [...parsedBy.entries()].filter(([, fs]) => fs.includes(file)).map(([t]) => t).sort();
    return { ...c, lockParsed: by.length
      ? { status: "PARSED", file, by, reason: `parsed by ${by.join(", ")}` }
      : { status: "NOT_PARSED", file, by: [], reason: `${file} was not reported parsed by any completed scanner` } };
  });
}
