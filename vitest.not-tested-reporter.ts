import { existsSync, readFileSync } from "node:fs";
import { PATH_EXCLUDED_ENV } from "./vitest.path-dependent.ts";

/**
 * Vitest marks a file whose tests were all skipped as "passed". This reporter adds the part that status leaves out: how many tests were skipped,
 * and which recorded reason (see packages/runner/src/not-tested.ts) stands behind them. Nothing here ever counts a skipped test as passed.
 *
 * Matching is by FILE: vitest knows how many tests a file skipped, and the probes know which reason they recorded for that file, but a skipped
 * test does not say which gate skipped it. So a skip is attributed to a reason only when the file recorded exactly one reason. A file that
 * skipped tests and recorded no reason, or more than one, stays UNATTRIBUTED; no Docker (or any other) reason is ever guessed for it.
 */
export interface SkipCounts { [file: string]: number }
export interface Rec { category: string; reason: string; file: string; detail: string }

/**
 * What the summary also needs to know, all optional (without it the summary is the plain skip accounting):
 *  - excluded: the test files the config left out of the run (never loaded by vitest). Their tests are unknown and never enter the skipped-test arithmetic.
 *  - excludedError: the left-out list was set but could not be read; this is reported as NOT_PERFORMED and never taken to mean "nothing was left out".
 *  - ran: the files vitest actually loaded. A recorded file that skipped nothing is a PROBE DIAGNOSTIC only when it is in this set.
 */
export interface SummaryOptions { excluded?: readonly string[]; excludedError?: string; ran?: ReadonlySet<string> }

export const MAX_EXCLUDED_ENTRIES = 2000;

/** Reads the CDAS_PATH_EXCLUDED value. Unset: nothing was left out. A present value must be a list of at most 2000 strings. */
export function parseExcluded(raw: string | undefined): { files: string[] } | { error: string } {
  if (raw === undefined) return { files: [] };
  let v: unknown;
  try { v = JSON.parse(raw); } catch (e) { return { error: `not valid JSON: ${(e as Error).message}` }; }
  if (!Array.isArray(v)) return { error: "not a list" };
  if (v.length > MAX_EXCLUDED_ENTRIES) return { error: `${v.length} entries, more than the limit of ${MAX_EXCLUDED_ENTRIES}` };
  if (!v.every((x) => typeof x === "string" && x.length > 0)) return { error: "the list holds something other than file names" };
  return { files: v as string[] };
}

export function buildNotTestedSummary(skipped: SkipCounts, records: Rec[], opts: SummaryOptions = {}): string[] {
  const byFile = new Map<string, Rec[]>();
  for (const r of records) byFile.set(r.file, [...(byFile.get(r.file) ?? []), r]);
  const attributed = new Map<string, { category: string; files: string[]; tests: number }>();
  const unattributed: string[] = [];
  let unTests = 0, attTests = 0;
  for (const [file, n] of Object.entries(skipped).sort(([a], [b]) => a.localeCompare(b))) {
    const recs = byFile.get(file) ?? [];
    const reasons = [...new Set(recs.map((r) => r.reason))];
    if (reasons.length === 1) {
      const key = reasons[0] as string;
      const cur = attributed.get(key) ?? { category: recs[0]?.category ?? "NOT_TESTED", files: [], tests: 0 };
      cur.files.push(`${file} (${n})`); cur.tests += n; attributed.set(key, cur); attTests += n;
    } else {
      unTests += n;
      unattributed.push(`${file} (${n})${reasons.length > 1 ? ` [several reasons recorded: ${reasons.join(", ")}; counts cannot be separated]` : ""}`);
    }
  }
  const noSkips = [...byFile.entries()].filter(([f]) => (skipped[f] ?? 0) === 0 && f !== "(unknown)" && f !== "(global setup)").map(([f, rs]) => ({ f, text: `${f} [${[...new Set(rs.map((r) => r.reason))].join(", ")}]` }));
  const ran = opts.ran;
  const withoutSkips = ran === undefined ? noSkips.map((x) => x.text) : [];
  const diagnostic = ran === undefined ? [] : noSkips.filter((x) => ran.has(x.f)).map((x) => x.text);
  const notLoaded = ran === undefined ? [] : noSkips.filter((x) => !ran.has(x.f)).map((x) => x.text);
  const runLevel = records.filter((r) => r.file === "(unknown)" || r.file === "(global setup)").map((r) => `${r.category} ${r.reason}: ${r.detail}`);
  const lines = ["NOT TESTED SUMMARY (a skipped test is not a passed test; reasons are matched to files, not to single tests)"];
  for (const [reason, v] of [...attributed.entries()].sort(([a], [b]) => a.localeCompare(b))) lines.push(`  ${v.category.padEnd(13)} ${reason.padEnd(20)} files=${v.files.length} skipped_tests=${v.tests}   ${v.files.join("; ")}`);
  lines.push(`  ${"UNATTRIBUTED".padEnd(13)} ${"(no reason recorded)".padEnd(20)} files=${unattributed.length} skipped_tests=${unTests}${unattributed.length ? `   ${unattributed.join("; ")}` : ""}`);
  lines.push(`  TOTAL skipped tests: ${attTests + unTests} = attributed ${attTests} + unattributed ${unTests}`);
  if (opts.excludedError !== undefined) lines.push(`  ${"NOT_PERFORMED".padEnd(13)} ${"PATH_DEPENDENT".padEnd(20)} list unreadable (${opts.excludedError}); which files were left out of the run is unknown, so none can be reported`);
  else if (opts.excluded !== undefined && opts.excluded.length > 0) lines.push(`  ${"NOT_TESTED".padEnd(13)} ${"PATH_DEPENDENT".padEnd(20)} files=${opts.excluded.length} tests=unknown   [left out of the run, never loaded; not in the TOTAL above; never passed] ${opts.excluded.join("; ")}`);
  if (withoutSkips.length) lines.push(`  RECORDED WITHOUT SKIPS (a reason was recorded but the file skipped nothing): ${withoutSkips.join("; ")}`);
  if (diagnostic.length) lines.push(`  PROBE DIAGNOSTIC (file ran, nothing skipped; NOT counted as untested): ${diagnostic.join("; ")}`);
  if (notLoaded.length) lines.push(`  RECORDED, FILE NOT LOADED (vitest did not run it; not counted as run, not passed): ${notLoaded.join("; ")}`);
  if (runLevel.length) lines.push(`  RUN-LEVEL (not tied to one file): ${runLevel.join("; ")}`);
  return lines;
}

/** The part of vitest's TestModule this reporter reads: the module's file and the tests whose own state is "skipped" (skip, todo and filtered-out tests). */
export interface ModuleLike { moduleId: string; children: { allTests(state?: "skipped"): Iterable<unknown> } }
/** Skipped tests per file, from each module's actual test states. A file with none is left out. */
export function countSkippedByFile(modules: ReadonlyArray<ModuleLike>, relativeTo: (p: string) => string): SkipCounts {
  const skipped: SkipCounts = {};
  for (const m of modules) {
    let n = 0;
    for (const _t of m.children.allTests("skipped")) n++;
    if (n > 0) { const key = relativeTo(String(m.moduleId)); skipped[key] = (skipped[key] ?? 0) + n; }
  }
  return skipped;
}

const rel = (p: string): string => {
  const norm = p.replace(/\\/g, "/");
  const root = process.cwd().replace(/\\/g, "/").replace(/\/$/, "");
  return norm.toLowerCase().startsWith(`${root.toLowerCase()}/`) ? norm.slice(root.length + 1) : norm;
};

export default class NotTestedReporter {
  /** Vitest 5 calls this on a configured reporter when the run ends (the older onFinished is only sent to API/UI clients, so it never fired here). */
  onTestRunEnd(testModules: ReadonlyArray<ModuleLike> = [], _unhandledErrors?: unknown): void {
    try {
      const skipped = countSkippedByFile(testModules, rel);
      const path = process.env.CDAS_NOT_TESTED_FILE;
      const records: Rec[] = [];
      if (path && existsSync(path)) {
        for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
          if (line.trim() === "") continue;
          try { const r = JSON.parse(line) as Rec; records.push({ ...r, file: rel(r.file) }); }
          catch (e) { console.warn(`NOT TESTED SUMMARY: a record line could not be read (${(e as Error).message}); it is not counted`); }
        }
      }
      const ex = parseExcluded(process.env[PATH_EXCLUDED_ENV]);
      const ran = new Set(testModules.map((m) => rel(String(m.moduleId))));
      const opts: SummaryOptions = "error" in ex ? { ran, excludedError: ex.error } : { ran, excluded: ex.files };
      console.log(`\n${buildNotTestedSummary(skipped, records, opts).join("\n")}\n`);
    } catch (e) {
      console.warn(`NOT TESTED SUMMARY could not be produced: ${(e as Error).message}. Skipped tests are NOT passed tests.`);
    }
  }
}
