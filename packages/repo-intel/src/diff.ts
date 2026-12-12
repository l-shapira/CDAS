import { z } from "zod";
import { hashJson } from "@cdas/core";
import { GitSafetyError, ignoredButNeeded, runGit, inScope, type ScopeSpec } from "@cdas/store";
import { byCodeUnit } from "./source.js";

/**
 * Stage 4b diff acceptance (doc §48.2). Two modes, both via `@cdas/store` `runGit` only (git preflight before every
 * call, no repository code executed):
 *   - `revision_pair`: base..head commits (both resolved to commit ids; refs validated before they reach git);
 *   - `working_tree`: a base revision (default HEAD) against the working tree, with staged / unstaged / untracked /
 *     deleted state recorded per file.
 * Paths outside the review scope are counted, never listed (nothing excluded is disclosed). A diff that cannot be
 * produced completely is `UNAVAILABLE` or `INCOMPLETE` with blockers; it is never silently empty.
 */

export const DIFF_SCHEMA = "cdas.diff.v1";
export const DIFF_EXTRACTOR = { name: "cdas.repo-intel.diff", version: "1" } as const;

export type DiffRequest =
  | { mode: "working_tree"; base?: string }
  | { mode: "revision_pair"; base: string; head: string };

export const DiffFileSchema = z.object({
  path: z.string(),
  old_path: z.string().nullable(),
  status: z.enum(["ADDED", "MODIFIED", "DELETED", "RENAMED", "COPIED", "TYPE_CHANGED", "UNTRACKED", "UNMERGED", "UNKNOWN"]),
  /** Working-tree mode only: change present in the index vs base / in the working tree vs index. */
  staged: z.boolean(),
  unstaged: z.boolean(),
  /** New-side changed line ranges (1-based, inclusive). null = not available (binary, quoted path, no hunks). */
  changed_ranges: z.array(z.tuple([z.number().int().positive(), z.number().int().positive()])).nullable(),
});
export type DiffFile = z.infer<typeof DiffFileSchema>;

export const DiffSchema = z.object({
  schema: z.literal(DIFF_SCHEMA),
  extractor: z.object({ name: z.string(), version: z.string() }),
  status: z.enum(["COMPLETE", "INCOMPLETE", "UNAVAILABLE"]),
  mode: z.enum(["revision_pair", "working_tree"]),
  base: z.object({ ref: z.string(), commit: z.string() }).nullable(),
  head: z.object({ ref: z.string(), commit: z.string() }).nullable(),
  /** Working-tree mode: working tree has uncommitted state. Pair mode: head is not the checked-out commit or tree is dirty. */
  head_matches_checkout: z.boolean(),
  files: z.array(DiffFileSchema),
  excluded_by_scope: z.number().int().nonnegative(),
  blockers: z.array(z.string()),
  digest: z.string().regex(/^[0-9a-f]{64}$/),
});
export type Diff = z.infer<typeof DiffSchema>;

/**
 * A revision-pair comparison needs Git revision semantics. On a directory that is not a Git work tree the request is
 * refused with this stable code; refs are never reinterpreted, no HEAD is invented and no comparison is claimed.
 * Distinct from INVALID_ARGUMENT (the arguments are well formed; the target cannot satisfy them).
 */
export const REVISION_PAIR_REQUIRES_GIT = "CDAS_REVISION_PAIR_REQUIRES_GIT" as const;
export class RevisionPairRequiresGitError extends Error {
  readonly code = REVISION_PAIR_REQUIRES_GIT;
  constructor(readonly base: string, readonly head: string) {
    super(`${REVISION_PAIR_REQUIRES_GIT}: revision_pair mode requires a Git work tree, but the target has no Git metadata; the requested revisions (base '${base}', head '${head}') were not resolved and no comparison was performed. Use working_tree mode for local source analysis without Git`);
    this.name = "RevisionPairRequiresGitError";
  }
}

export class DiffArgumentError extends Error {
  constructor(message: string) { super(`INVALID_ARGUMENT: ${message}`); this.name = "DiffArgumentError"; }
}

/** Conservative ref grammar: no leading '-', no whitespace/control/glob/revision-operators beyond ~ and ^ suffixes. */
const REF_RE = /^(?!-)[A-Za-z0-9._/@-]{1,200}(?:[~^][0-9]{0,4})*$/;
export function validateRef(ref: string): string {
  if (!REF_RE.test(ref) || ref.includes("..") || ref.endsWith(".lock") || ref.endsWith("/")) throw new DiffArgumentError(`revision '${ref.slice(0, 80)}' is not an accepted ref/commit expression`);
  return ref;
}

function z0(out: string): string[] {
  return out.split("\0").filter((x) => x.length > 0);
}

interface NameStatus { status: DiffFile["status"]; path: string; old: string | null }
const STATUS: Record<string, DiffFile["status"]> = { A: "ADDED", M: "MODIFIED", D: "DELETED", R: "RENAMED", C: "COPIED", T: "TYPE_CHANGED", U: "UNMERGED" };

function parseNameStatus(out: string): NameStatus[] {
  const t = z0(out), res: NameStatus[] = [];
  for (let i = 0; i < t.length; i++) {
    const code = t[i]!;
    const kind = STATUS[code[0]!] ?? "UNKNOWN";
    if (code[0] === "R" || code[0] === "C") { res.push({ status: kind, old: t[i + 1] ?? null, path: t[i + 2] ?? "" }); i += 2; }
    else { res.push({ status: kind, old: null, path: t[i + 1] ?? "" }); i += 1; }
  }
  return res.filter((r) => r.path !== "");
}

/** `git diff -U0` → per-path new-side ranges. Quoted (unusual) paths yield null ranges for that file. */
function parseHunks(out: string): Map<string, [number, number][] | null> {
  const res = new Map<string, [number, number][] | null>();
  let cur: string | null = null, binary = false;
  for (const line of out.split("\n")) {
    if (line.startsWith("diff --git ")) { cur = null; binary = false; continue; }
    if (line.startsWith("Binary files ")) { binary = true; continue; }
    if (line.startsWith("+++ ")) {
      const p = line.slice(4);
      if (p === "/dev/null") { cur = null; continue; }
      if (p.startsWith("b/")) { cur = p.slice(2); res.set(cur, binary ? null : []); }
      else { cur = null; }
      continue;
    }
    const m = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (m && cur !== null) {
      const start = Number(m[1]), n = m[2] === undefined ? 1 : Number(m[2]);
      const arr = res.get(cur);
      if (arr) arr.push(n === 0 ? [Math.max(start, 1), Math.max(start, 1)] : [start, start + n - 1]);
    }
  }
  return res;
}

/** Refs are validated before anything else runs (fail fast, before binding or any git call). */
export function validateRequest(req: DiffRequest): void {
  validateRef(req.mode === "working_tree" ? req.base ?? "HEAD" : req.base);
  if (req.mode === "revision_pair") validateRef(req.head);
}

const finish = (d: Omit<Diff, "digest">): Diff => DiffSchema.parse({ ...d, digest: hashJson(d) });

export function computeDiff(root: string, req: DiffRequest, scope: ScopeSpec, opts: { gitAvailable: boolean; countLines: (path: string) => number | null; gitSkipped?: string | undefined }): Diff {
  const base0 = { schema: DIFF_SCHEMA, extractor: { ...DIFF_EXTRACTOR }, mode: req.mode } as const;
  const unavailable = (reason: string): Diff => finish({ ...base0, status: "UNAVAILABLE", base: null, head: null, head_matches_checkout: false, files: [], excluded_by_scope: 0, blockers: [reason] });
  if (!opts.gitAvailable) {
    if (opts.gitSkipped) {
      return unavailable(`git was not run (${opts.gitSkipped}); the source was bound from the files on disk and no changed-file manifest is available`);
    }
    return unavailable("no Git metadata: the repository is not a git work tree, so no changed-file manifest can be produced; a complete review claim is blocked");
  }

  const baseRef = req.mode === "working_tree" ? validateRef(req.base ?? "HEAD") : validateRef(req.base);
  const headRef = req.mode === "revision_pair" ? validateRef(req.head) : "HEAD";
  const resolve = (ref: string): string => runGit(root, ["rev-parse", "--verify", "--end-of-options", `${ref}^{commit}`]).trim();
  let baseCommit: string, headCommit: string, checkout: string;
  try {
    baseCommit = resolve(baseRef);
    headCommit = resolve(headRef);
    checkout = resolve("HEAD");
  } catch (e) {
    if (e instanceof GitSafetyError) throw e;
    return unavailable(`revision cannot be resolved to a commit (${(e as Error).message.split("\n")[0]}); identity is ambiguous so no manifest is produced`);
  }
  const blockers: string[] = [];
  const common = ["--no-ext-diff", "--no-textconv", "--no-color"];
  const rev = (a: string[]): string => runGit(root, ["-c", "core.quotepath=false", ...a]);
  const files = new Map<string, DiffFile>();
  const put = (e: NameStatus, staged: boolean, unstaged: boolean): void => {
    const prev = files.get(e.path);
    files.set(e.path, { path: e.path, old_path: e.old ?? prev?.old_path ?? null, status: e.status, staged: staged || (prev?.staged ?? false), unstaged: unstaged || (prev?.unstaged ?? false), changed_ranges: null });
  };
  let hunks: Map<string, [number, number][] | null>;

  if (req.mode === "revision_pair") {
    for (const e of parseNameStatus(rev(["diff", "-z", "--name-status", "-M", ...common, baseCommit, headCommit]))) put(e, false, false);
    hunks = parseHunks(rev(["diff", "-U0", "-M", ...common, baseCommit, headCommit]));
  } else {
    // Net change of the working tree vs base, then which side (index / working tree) carries it.
    for (const e of parseNameStatus(rev(["diff", "-z", "--name-status", "-M", ...common, baseCommit]))) put(e, false, false);
    const staged = new Set(parseNameStatus(rev(["diff", "--cached", "-z", "--name-status", "-M", ...common, baseCommit])).map((e) => e.path));
    const unstaged = new Set(parseNameStatus(rev(["diff", "-z", "--name-status", "-M", ...common])).map((e) => e.path));
    for (const [p, f] of files) files.set(p, { ...f, staged: staged.has(p), unstaged: unstaged.has(p) });
    for (const p of staged) if (!files.has(p)) blockers.push("a path is staged but absent from the net working-tree diff; manifest cannot be reconciled");
    // New files count even when .gitignore lists them; only generated folders (bin, obj, caches) are left out.
    for (const p of [...z0(rev(["ls-files", "-z", "--others", "--exclude-standard"])), ...ignoredButNeeded(root)]) if (!files.has(p)) files.set(p, { path: p, old_path: null, status: "UNTRACKED", staged: false, unstaged: true, changed_ranges: null });
    hunks = parseHunks(rev(["diff", "-U0", "-M", ...common, baseCommit]));
  }

  const headMatches = checkout === headCommit;
  if (req.mode === "revision_pair" && !headMatches) blockers.push("head is not the checked-out commit: changed symbols cannot be read from the bound working tree (NOT_PERFORMED); the file manifest is still complete");
  if (req.mode === "working_tree" && headCommit !== checkout) blockers.push("internal: head resolved differently from the checkout");

  let excluded = 0;
  const out: DiffFile[] = [];
  for (const f of [...files.values()].sort((a, b) => byCodeUnit(a.path, b.path))) {
    if (!inScope(scope, f.path)) { excluded++; continue; }
    let ranges: [number, number][] | null = hunks.get(f.path) ?? null;
    if (f.status === "UNTRACKED" || f.status === "ADDED") { const n = opts.countLines(f.path); ranges = n && n > 0 ? [[1, n]] : null; }
    if (f.status === "DELETED") ranges = null;
    out.push({ ...f, changed_ranges: ranges && ranges.length ? ranges : null });
  }
  return finish({
    ...base0, status: blockers.some((b) => !b.startsWith("head is not the checked-out")) ? "INCOMPLETE" : "COMPLETE",
    base: { ref: baseRef, commit: baseCommit }, head: { ref: headRef, commit: headCommit },
    head_matches_checkout: headMatches,
    files: out, excluded_by_scope: excluded, blockers,
  });
}
