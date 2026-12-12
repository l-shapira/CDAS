import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { z } from "zod";
import { DEFAULT_LIMITS, enforceLimit, hashJson, isCodebaseEntry, /* unused: isCodebaseFile, */ nativeBuildOutput, type Clock, type Limits, logSwallowed } from "@cdas/core";
import { AuditLog } from "./audit.js";
import { readVerified, writeVerified } from "./artifacts.js";
import { fileHash, GENERATED_FOLDERS, ignoredButNeeded } from "./binding.js";
import { discoverGitDir, GitSafetyError, gitSafety, isGitWorkTree as detectGitWorkTree, runGit } from "./gitsafety.js";
import { addToHashIndex, buildHashIndex, checkHash } from "./hashindex.js";

/**
 * Stage 9d intake contract (user decisions D10-D13 and review corrections R1/R2, 2026-10-14):
 * capture -> initial diff report -> UNSIGNED_INTAKE_ACKNOWLEDGMENT bound to the report digest -> frozen review identity.
 * Every sandbox execution is admitted only through `admitDispatch`, which refuses an unacknowledged, digest-mismatched,
 * invalidated or changed submission. A change after acknowledgment invalidates the submission permanently (append-only);
 * a new submission is required and no baseline is ever silently updated.
 *
 * Nothing here is proof of human presence or a gate decision: the acknowledgment is an intake record. Final gates stay
 * blocked until Stage 14 signed receipts.
 *
 * <intake>/audit.jsonl                          hash-chained, append-only
 * <intake>/submissions/S-NNNNNN/submission.json cdas.submission.v1 (immutable)
 * <intake>/submissions/S-NNNNNN/report.json     cdas.submission_report.v1 (immutable)
 * <intake>/submissions/S-NNNNNN/ack.json        cdas.intake_acknowledgment.v1 (immutable)
 * <intake>/submissions/S-NNNNNN/invalidated.json cdas.submission_invalidation.v1 (immutable)
 */

export const SUBMISSION_SCHEMA = "cdas.submission.v1";
export const SUBMISSION_REPORT_SCHEMA = "cdas.submission_report.v1";
export const INTAKE_ACK_SCHEMA = "cdas.intake_acknowledgment.v1";
export const INVALIDATION_SCHEMA = "cdas.submission_invalidation.v1";

export const INTAKE_NOTICE = "UNSIGNED INTAKE RECORD: acknowledging this report records that the submission content was presented, bound to the "
  + "report digest. It is not proof of human presence, not an approval, not a gate decision and not an integrity certification. Final gates stay "
  + "blocked until Stage 14 signed receipts. Remote-tracking data is the local ref as last fetched; CDAS never fetches and never presents it as the live remote.";
export type IntakeErrorCode = "UNKNOWN_SUBMISSION" | "ROOT_MISMATCH" | "NOT_ACKNOWLEDGED" | "ALREADY_ACKNOWLEDGED"
  | "DIGEST_MISMATCH" | "SUBMISSION_INVALIDATED" | "SUBMISSION_CHANGED" | "STORE_INSIDE_REVIEWED_TREE" | "INVALID_INPUT";

export class IntakeError extends Error {
  constructor(readonly code: IntakeErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "IntakeError";
  }
}

const Sha = z.string().regex(/^[0-9a-f]{64}$/);
const FileEntrySchema = z.strictObject({ path: z.string().min(1), sha256: Sha });
export type FileEntry = z.infer<typeof FileEntrySchema>;
const ClassSchema = z.strictObject({ count: z.number().int().nonnegative(), digest: Sha, files: z.array(FileEntrySchema) });
const CountedSchema = z.strictObject({ path: z.string(), reason: z.string(), file_count: z.number().int().nonnegative() });

/** R2: the scope of a captured tree. Every walked file is in exactly one class; exclusions are counted, never silent. */
const TreeManifestSchema = z.strictObject({
  scope_note: z.string(),
  included: ClassSchema,
  dependencies: ClassSchema,
  ignored: z.union([ClassSchema, z.strictObject({ status: z.literal("NOT_APPLICABLE"), reason: z.string() })]),
  excluded: z.array(CountedSchema),
  total_files_walked: z.number().int().nonnegative(),
  /** hashJson of the included and dependency digests: the frozen review identity (ignored files are reported, not frozen). */
  frozen_digest: Sha,
});
export type TreeManifest = z.infer<typeof TreeManifestSchema>;

const RepoSchema = z.strictObject({
  vcs: z.enum(["git", "none"]),
  identity: z.string(),
  head: z.strictObject({ commit: z.string(), tree: z.string(), branch: z.string().nullable() }).nullable(),
});

const SubmissionSchema = z.strictObject({
  schema: z.literal(SUBMISSION_SCHEMA),
  submission_id: z.string().regex(/^S-\d{6}$/),
  root: z.string(),
  captured_at: z.string(),
  repo: RepoSchema,
  tree: TreeManifestSchema,
});
export type Submission = z.infer<typeof SubmissionSchema>;

const NameStatusSchema = z.strictObject({ status: z.string(), path: z.string(), from: z.string().nullable() });
const Performed = <T extends z.ZodTypeAny>(t: T) => z.union([t, z.strictObject({ status: z.literal("NOT_PERFORMED"), reason: z.string() })]);
// Strip legacy-only keys when reading older stored reports. Newly published
// reports contain only the current intake evidence below.
const ReportSchema = z.object({
  schema: z.literal(SUBMISSION_REPORT_SCHEMA),
  submission_id: z.string(),
  submission_digest: Sha,
  generated_at: z.string(),
  notice: z.string(),
  scope: z.strictObject({
    included: z.number(), dependencies: z.number(), ignored: z.number().nullable(), excluded: z.array(CountedSchema), note: z.string(),
  }),
  head_comparison: Performed(z.strictObject({
    status: z.literal("PERFORMED"), head: z.string(), staged: z.array(NameStatusSchema), unstaged: z.array(NameStatusSchema),
    untracked: z.array(z.string()), deleted: z.array(z.strictObject({ path: z.string(), where: z.enum(["staged", "unstaged"]) })),
    renamed: z.array(z.strictObject({ from: z.string(), to: z.string(), where: z.enum(["staged", "unstaged"]) })),
  })),
  remote_tracking: Performed(z.strictObject({
    status: z.literal("PERFORMED"), ref: z.string(), commit: z.string(), ahead: z.number(), behind: z.number(),
    last_fetch_at: z.string().nullable(), ref_updated_at: z.string().nullable(), age_seconds: z.number().nullable(), warning: z.string(),
  })),
  duplicates: z.array(z.strictObject({ path: z.string(), duplicate_of: z.string(), sha256: Sha })),
  alerts: z.array(z.string()),
});
export type SubmissionReport = z.infer<typeof ReportSchema>;

const AckSchema = z.strictObject({
  schema: z.literal(INTAKE_ACK_SCHEMA),
  kind: z.literal("UNSIGNED_INTAKE_ACKNOWLEDGMENT"),
  submission_id: z.string(),
  report_digest: Sha,
  recorded_at: z.string(),
  notice: z.string(),
});
export type IntakeAcknowledgment = z.infer<typeof AckSchema>;

const InvalidationSchema = z.strictObject({
  schema: z.literal(INVALIDATION_SCHEMA), submission_id: z.string(), recorded_at: z.string(), reason: z.string(), changed: z.array(z.string()),
});

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function classOf(files: FileEntry[]): z.infer<typeof ClassSchema> {
  const sorted = [...files].sort((a, b) => byCodeUnit(a.path, b.path));
  return { count: sorted.length, digest: hashJson(sorted), files: sorted };
}

const sameOrInside = (inner: string, outer: string): boolean => {
  const fold = (p: string): string => (process.platform === "win32" ? p.toLowerCase() : p);
  const rel = relative(fold(outer), fold(inner));
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
};
const real = (p: string): string => (existsSync(p) ? realpathSync.native(p) : resolve(p));
/** The reason recorded for a CDAS-owned folder left out of the frozen tree. The dispatch check reads it back, so both sides use this one text. */
const CDAS_OWNED_REASON = "CDAS-owned storage/scratch inside the tree";

function isGitWorkTree(root: string): boolean {
  try { return detectGitWorkTree(root); } catch (e) { if (e instanceof GitSafetyError) throw e; logSwallowed("intake.is_git_work_tree_failed", e, {}, "INFO");
    return false;
  }
}
const gitZ = (root: string, args: string[]): string[] => runGit(root, [...args, "-z"]).split("\0").filter((x) => x.length > 0);
function tryGit(root: string, args: string[]): string | null {
  try { return runGit(root, args).trim(); } catch (e) { logSwallowed("intake.try_git_failed", e, {}, "INFO");
    return null;
  }
}

export interface CaptureOptions {
  /** Absolute CDAS-owned directories (store, scratch). Any inside the tree are excluded and counted (R2), never hashed. */
  cdasOwned?: readonly string[];
  limits?: Limits;
}

/**
 * Walks the whole tree (R2). Classes, in precedence order: `.git` directories (counted), CDAS-owned directories (counted),
 * files under any `node_modules` with an accepted codebase extension (hashed as `dependencies`), generated folders such as bin, obj and caches (hashed as `ignored`, reported but not frozen; .gitignore is never used),
 * accepted source/build/configuration formats (hashed as `included`); every other file is excluded without reading its contents. Symlinks are never followed.
 */
export function captureTree(root: string, opts: CaptureOptions = {}): TreeManifest {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const rootReal = real(root);
  const owned = (opts.cdasOwned ?? []).map(real).filter((d) => sameOrInside(d, rootReal) && d !== rootReal);
  const ownedCounts = new Map<string, number>(owned.map((d) => [d, 0]));
  let gitDirFiles = 0;
  const all: string[] = [];
  const countAll = (abs: string): number => {
    let n = 0;
    for (const name of readdirSync(abs)) {
      const p = join(abs, name);
      n += lstatSync(p).isDirectory() ? countAll(p) : 1;
    }
    return n;
  };
  const walk = (rel: string): void => {
    for (const name of readdirSync(join(root, rel)).sort()) {
      const r = rel ? `${rel}/${name}` : name;
      const abs = join(root, r);
      const st = lstatSync(abs);
      if (st.isDirectory()) {
        if (name === ".git") { gitDirFiles += countAll(abs); continue; }
        const own = owned.find((d) => real(abs) === d);
        if (own !== undefined) { ownedCounts.set(own, countAll(abs)); continue; }
        walk(r);
      } else {
        if (name === ".git") { gitDirFiles += 1; continue; } // a submodule/worktree gitfile
        all.push(r);
        enforceLimit(limits, "maxFiles", all.length, `intake capture ${root}`);
        enforceLimit(limits, "maxPathLength", r.length, `intake path ${r.slice(0, 80)}`);
      }
    }
  };
  walk("");
  const included: FileEntry[] = [];
  const dependencies: FileEntry[] = [];
  const ignored: FileEntry[] = [];
  const excludedTypes = new Map<string, number>();
  const nativeOutput = new Set(nativeBuildOutput(all)); // build/, out/, Debug/ ... below a C/C++ project file
  for (const p of all) {
    if (!isCodebaseEntry(root, p)) {
      const leaf = p.split(/[\\/]/).pop() ?? p;
      const dot = leaf.lastIndexOf(".");
      const type = dot > 0 ? leaf.slice(dot).toLowerCase() : "[extensionless/unknown]";
      excludedTypes.set(type, (excludedTypes.get(type) ?? 0) + 1);
      continue;
    }
    // The accepted-format decision above must precede this read/hash so data and build artifacts stay outside review scope.
    const e = { path: p, sha256: fileHash(root, p, limits) };
    if (p.split("/").includes("node_modules")) dependencies.push(e);
    else if (nativeOutput.has(p) || p.split("/").some((seg) => GENERATED_FOLDERS.has(seg))) ignored.push(e);
    else included.push(e);
  }
  const inc = classOf(included);
  const dep = classOf(dependencies);
  const excluded = [
    { path: ".git", reason: "git metadata (repository state, not reviewed content)", file_count: gitDirFiles },
    ...[...excludedTypes.entries()].sort(([a], [b]) => byCodeUnit(a, b)).map(([type, file_count]) => ({ path: type, reason: "file type is not on the accepted codebase source/build/configuration allowlist; contents were not read", file_count })),
    ...[...ownedCounts.entries()].map(([d, n]) => ({ path: relative(rootReal, d).replace(/\\/g, "/"), reason: CDAS_OWNED_REASON, file_count: n })),
  ];
  return {
    scope_note: "Whole tree walked. `included` is the reviewed subject; `dependencies` is accepted codebase formats under node_modules (hashed, verified by the "
      + "pre-execution integrity gate); `ignored` is accepted-format generated build output and caches (hashed and reported, not part of the frozen identity); `excluded` lists Git metadata, CDAS-owned storage, and every file outside the accepted source/build/configuration allowlist, which is excluded without reading contents. .gitignore does not control intake.",
    included: inc,
    dependencies: dep,
    ignored: classOf(ignored),
    excluded,
    total_files_walked: all.length + gitDirFiles + [...ownedCounts.values()].reduce((a, b) => a + b, 0),
    frozen_digest: hashJson({ included: inc.digest, dependencies: dep.digest }),
  };
}

function repoInfo(root: string): Submission["repo"] {
  if (!gitSafety(root).safe || !isGitWorkTree(root)) return { vcs: "none", identity: "none", head: null };
  const identity = tryGit(root, ["config", "--get", "remote.origin.url"]) || "local";
  const commit = tryGit(root, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]);
  if (!commit) return { vcs: "git", identity, head: null };
  const branch = tryGit(root, ["symbolic-ref", "--quiet", "--short", "HEAD"]);
  return { vcs: "git", identity, head: { commit, tree: runGit(root, ["rev-parse", "--verify", "HEAD^{tree}"]).trim(), branch: branch || null } };
}

function nameStatus(root: string, args: string[]): z.infer<typeof NameStatusSchema>[] {
  const parts = gitZ(root, ["diff", "--no-ext-diff", "--no-textconv", "--name-status", "-M", ...args]);
  const out: z.infer<typeof NameStatusSchema>[] = [];
  for (let i = 0; i < parts.length;) {
    const status = parts[i++]!;
    if (/^[RC]/.test(status)) { const from = parts[i++]!; const to = parts[i++]!; out.push({ status, path: to, from }); }
    else out.push({ status, path: parts[i++]!, from: null });
  }
  return out;
}

function duplicates(files: readonly FileEntry[]): SubmissionReport["duplicates"] {
  const index = buildHashIndex([]);
  const out: SubmissionReport["duplicates"] = [];
  for (const f of files) {
    const e = { sha256: f.sha256, label: f.path, location: "submission" };
    const m = checkHash(index, e);
    if (m !== null) out.push({ path: f.path, duplicate_of: m.existing_label, sha256: m.sha256 });
    else addToHashIndex(index, e);
  }
  return out;
}

function nextId(dir: string, prefix: "S", re: RegExp): string {
  const n = existsSync(dir) ? readdirSync(dir).filter((f) => re.test(f)).length : 0;
  return `${prefix}-${String(n + 1).padStart(6, "0")}`;
}

export function computeSubmissionDigest(submission: Submission): string {
  const { captured_at: _capturedAt, ...rest } = submission;
  return hashJson(rest);
}

export function computeReportDigest(report: SubmissionReport): string {
  const { generated_at: _generatedAt, ...rest } = report;
  return hashJson(rest);
}

export class IntakeStore {
  readonly limits: Limits;
  private readonly log: AuditLog;

  constructor(readonly dir: string, private readonly clock: Clock, limits: Limits = DEFAULT_LIMITS) {
    if (!isAbsolute(dir)) throw new IntakeError("INVALID_INPUT", `intake store must be an absolute path, got '${dir}'`);
    this.limits = limits;
    mkdirSync(join(dir, "submissions"), { recursive: true });
    this.log = new AuditLog(join(dir, "audit.jsonl"), clock, limits);
  }

  /** CDAS-owned storage must lie outside every reviewed tree (checked on every call that takes a root). */
  private assertOutside(root: string): void {
    if (sameOrInside(real(this.dir), real(root)))
      throw new IntakeError("STORE_INSIDE_REVIEWED_TREE", `the intake store '${this.dir}' lies inside the reviewed tree '${root}'; configure memory_dir outside it`);
  }

  private subDir(id: string): string {
    if (!/^S-\d{6}$/.test(id)) throw new IntakeError("UNKNOWN_SUBMISSION", `invalid submission id '${id}'`);
    const d = join(this.dir, "submissions", id);
    if (!existsSync(join(d, "submission.json"))) throw new IntakeError("UNKNOWN_SUBMISSION", `unknown submission ${id}`);
    return d;
  }

  private refuse(op: string, e: IntakeError): never {
    this.log.append("REJECTED", { op, code: e.code, message: e.message });
    throw e;
  }

  submit(a: { root: string; snapshot_id?: string | undefined; cdasOwned?: readonly string[] }): { submission: Submission; report: SubmissionReport; report_digest: string } {
    const root = resolve(a.root);
    this.assertOutside(root);
    const captured_at = this.clock.nowIso();
    const repo = repoInfo(root);
    const tree = captureTree(root, { cdasOwned: [this.dir, ...(a.cdasOwned ?? [])], limits: this.limits });
    const submission_id = nextId(join(this.dir, "submissions"), "S", /^S-\d{6}$/);
    const submission: Submission = { schema: SUBMISSION_SCHEMA, submission_id, root, captured_at, repo, tree };
    const alerts: string[] = [];
    const gs = gitSafety(root);
    if (!gs.safe) alerts.push(`GIT_SKIPPED: git was not run (${gs.reasons.join("; ")}); this submission was captured from disk as a non-git tree`);
    for (const x of tree.excluded) if (x.reason === CDAS_OWNED_REASON) alerts.push(`CDAS_OWNED_INSIDE_TREE: '${x.path}' (${x.file_count} files) is CDAS storage/scratch inside the reviewed tree; excluded from the capture`);

    // D10a: submission vs local HEAD
    let head_comparison: SubmissionReport["head_comparison"];
    if (repo.vcs !== "git") head_comparison = { status: "NOT_PERFORMED", reason: "not a git work tree: there is no local HEAD to compare against" };
    else if (repo.head === null) head_comparison = { status: "NOT_PERFORMED", reason: "the repository has no commit yet: every file is new" };
    else {
      const staged = nameStatus(root, ["--cached", repo.head.commit]);
      const unstaged = nameStatus(root, []);
      const tag = (w: "staged" | "unstaged", l: typeof staged) => l.map((x) => ({ ...x, where: w }));
      const both = [...tag("staged", staged), ...tag("unstaged", unstaged)];
      head_comparison = {
        status: "PERFORMED", head: repo.head.commit, staged, unstaged,
        untracked: [...new Set([...gitZ(root, ["ls-files", "--others", "--exclude-standard"]), ...ignoredButNeeded(root)])].sort(byCodeUnit),
        deleted: both.filter((x) => x.status === "D").map((x) => ({ path: x.path, where: x.where })),
        renamed: both.filter((x) => x.status.startsWith("R")).map((x) => ({ from: x.from!, to: x.path, where: x.where })),
      };
    }

    // D10b: local HEAD vs the local remote-tracking ref, never fetched
    let remote_tracking: SubmissionReport["remote_tracking"];
    const upstream = repo.head === null ? null : tryGit(root, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"]);
    if (repo.vcs !== "git") remote_tracking = { status: "NOT_PERFORMED", reason: "not a git work tree" };
    else if (!upstream) remote_tracking = { status: "NOT_PERFORMED", reason: "NO_UPSTREAM: the current branch has no remote-tracking ref configured (or there is no commit); nothing to compare, and CDAS never fetches" };
    else {
      const commit = runGit(root, ["rev-parse", "--verify", "@{upstream}^{commit}"]).trim();
      const [ahead, behind] = runGit(root, ["rev-list", "--left-right", "--count", "HEAD...@{upstream}"]).trim().split(/\s+/).map(Number) as [number, number];
      const gitDir = discoverGitDir(root);
      const fetchHead = gitDir === null ? null : join(gitDir, "FETCH_HEAD");
      const last_fetch_at = fetchHead !== null && existsSync(fetchHead) ? statSync(fetchHead).mtime.toISOString() : null;
      const refLog = tryGit(root, ["reflog", "show", "--date=iso-strict", "-1", "--format=%gd", `refs/remotes/${upstream}`]);
      const m = refLog ? /@\{([^}]+)\}$/.exec(refLog) : null;
      const ref_updated_at = m ? new Date(m[1]!).toISOString() : null;
      const seen = last_fetch_at ?? ref_updated_at;
      const age_seconds = seen === null ? null : Math.max(0, Math.round((Date.parse(captured_at) - Date.parse(seen)) / 1000));
      const warning = `REMOTE_TRACKING_IS_LOCAL: '${upstream}' at ${commit} is the local ref as of ${seen ?? "an unknown time (no FETCH_HEAD, no reflog)"}`
        + `${age_seconds !== null ? ` (${age_seconds} s before capture)` : ""}; CDAS did not fetch and this is not the live remote`;
      alerts.push(warning);
      remote_tracking = { status: "PERFORMED", ref: upstream, commit, ahead, behind, last_fetch_at, ref_updated_at, age_seconds, warning };
    }

    const report: SubmissionReport = {
      schema: SUBMISSION_REPORT_SCHEMA, submission_id, submission_digest: computeSubmissionDigest(submission), generated_at: captured_at, notice: INTAKE_NOTICE,
      scope: {
        included: tree.included.count, dependencies: tree.dependencies.count, ignored: "count" in tree.ignored ? tree.ignored.count : null,
        excluded: tree.excluded, note: tree.scope_note,
      },
      head_comparison, remote_tracking,
      duplicates: duplicates(tree.included.files), alerts,
    };
    const dir = join(this.dir, "submissions", submission_id);
    mkdirSync(dir, { recursive: false });
    writeVerified(join(dir, "submission.json"), submission, SubmissionSchema, { immutable: true });
    writeVerified(join(dir, "report.json"), report, ReportSchema, { immutable: true });
    const report_digest = computeReportDigest(report);
    this.log.append("INTAKE_SUBMISSION_CAPTURED", { submission_id, root, frozen_digest: tree.frozen_digest, report_digest });
    return { submission, report, report_digest };
  }

  submission(id: string): Submission {
    return readVerified(join(this.subDir(id), "submission.json"), SubmissionSchema, { maxBytes: this.limits.maxArtifactBytes }).value;
  }

  /** The stored report with its digest; the report must still be bound to its submission record. */
  report(id: string): { report: SubmissionReport; report_digest: string } {
    const sub = this.submission(id);
    const { value } = readVerified(join(this.subDir(id), "report.json"), ReportSchema, {
      maxBytes: this.limits.maxArtifactBytes, crossCheck: (r) => (r.submission_digest === computeSubmissionDigest(sub) ? null : "report is not bound to the stored submission"),
    });
    return { report: value, report_digest: computeReportDigest(value) };
  }

  acknowledgment(id: string): IntakeAcknowledgment | null {
    const p = join(this.subDir(id), "ack.json");
    return existsSync(p) ? readVerified(p, AckSchema).value : null;
  }

  invalidation(id: string): z.infer<typeof InvalidationSchema> | null {
    const p = join(this.subDir(id), "invalidated.json");
    return existsSync(p) ? readVerified(p, InvalidationSchema).value : null;
  }

  /** D12: UNSIGNED_INTAKE_ACKNOWLEDGMENT bound to the report digest. A digest mismatch requires a new submission. */
  acknowledge(id: string, report_digest: string): IntakeAcknowledgment {
    const dir = this.subDir(id);
    const inv = this.invalidation(id);
    if (inv !== null) return this.refuse("acknowledge", new IntakeError("SUBMISSION_INVALIDATED", `${id} was invalidated at ${inv.recorded_at} (${inv.reason}); create a new submission`));
    if (this.acknowledgment(id) !== null) return this.refuse("acknowledge", new IntakeError("ALREADY_ACKNOWLEDGED", `${id} is already acknowledged; acknowledgments are immutable`));
    const { report_digest: actual } = this.report(id);
    if (report_digest !== actual) return this.refuse("acknowledge", new IntakeError("DIGEST_MISMATCH", `report digest ${report_digest} does not match ${id}'s report (${actual}); create a new submission and review its report`));
    const ack: IntakeAcknowledgment = {
      schema: INTAKE_ACK_SCHEMA, kind: "UNSIGNED_INTAKE_ACKNOWLEDGMENT", submission_id: id, report_digest, recorded_at: this.clock.nowIso(), notice: INTAKE_NOTICE,
    };
    writeVerified(join(dir, "ack.json"), ack, AckSchema, { immutable: true });
    this.log.append("INTAKE_ACKNOWLEDGED", { submission_id: id, report_digest, kind: ack.kind });
    return ack;
  }

  /**
   * D12/D13: the only admission to a sandbox run. Refuses an unknown, unacknowledged, digest-mismatched or invalidated submission,
   * a root other than the submitted one, and a tree that no longer equals the frozen identity (which invalidates the submission
   * permanently). Returns the frozen submission on admission.
   */
  admitDispatch(id: string, root: string): Submission {
    const op = "admitDispatch";
    let sub: Submission;
    try { sub = this.submission(id); } catch (e) {
      if (e instanceof IntakeError) return this.refuse(op, e);
      throw e;
    }
    if (real(sub.root) !== real(resolve(root))) return this.refuse(op, new IntakeError("ROOT_MISMATCH", `${id} was submitted for '${sub.root}', not '${root}'`));
    const inv = this.invalidation(id);
    if (inv !== null) return this.refuse(op, new IntakeError("SUBMISSION_INVALIDATED", `${id} was invalidated at ${inv.recorded_at} (${inv.reason}); create a new submission`));
    const ack = this.acknowledgment(id);
    if (ack === null) return this.refuse(op, new IntakeError("NOT_ACKNOWLEDGED", `${id} has no intake acknowledgment; review its report and call cdas_acknowledge_submission with the report digest`));
    const { report_digest } = this.report(id);
    if (ack.report_digest !== report_digest) return this.refuse(op, new IntakeError("DIGEST_MISMATCH", `${id}'s acknowledgment is bound to ${ack.report_digest}, the stored report is ${report_digest}`));
    // The same CDAS-owned folders that were left out when the tree was frozen (store, sandbox scratch) are left out again. Without this, the
    // sandbox's own working files, which sit inside the reviewed root when the scratch folder is there, looked like a change to the tree.
    const now = captureTree(sub.root, { limits: this.limits, cdasOwned: [this.dir, ...frozenCdasOwned(sub)] });
    if (now.frozen_digest !== sub.tree.frozen_digest) {
      const changed = [
        ...changedPaths(sub.tree.included.files, now.included.files),
        ...changedPaths(sub.tree.dependencies.files, now.dependencies.files),
      ];
      const reason = `the tree changed after acknowledgment (${changed.length} path(s))`;
      writeVerified(join(this.subDir(id), "invalidated.json"), { schema: INVALIDATION_SCHEMA, submission_id: id, recorded_at: this.clock.nowIso(), reason, changed }, InvalidationSchema, { immutable: true });
      this.log.append("INTAKE_INVALIDATED", { submission_id: id, reason, changed: changed.length });
      return this.refuse(op, new IntakeError("SUBMISSION_CHANGED", `${id}: ${reason}: ${changed.slice(0, 20).join(", ")}${changed.length > 20 ? ` (+${changed.length - 20} more)` : ""}; the submission is invalidated, create a new one`));
    }
    this.log.append("INTAKE_DISPATCH_ADMITTED", { submission_id: id, frozen_digest: sub.tree.frozen_digest });
    return sub;
  }

  auditEntries() {
    return this.log.entries();
  }
}

/**
 * The CDAS-owned folders (as absolute paths) that the frozen tree left out. They come from the stored, verified submission, never from the
 * caller. An entry that is not a plain relative path below the root is ignored (and logged), so a damaged record cannot widen what is skipped.
 */
function frozenCdasOwned(sub: Submission): string[] {
  const out: string[] = [];
  for (const e of sub.tree.excluded) {
    if (e.reason !== CDAS_OWNED_REASON) continue;
    const rel = e.path;
    if (typeof rel !== "string" || rel === "" || rel === "." || isAbsolute(rel) || rel.split(/[\\/]/).includes("..")) {
      logSwallowed("intake.frozen_cdas_owned_rejected", new Error(`excluded path '${String(rel)}' is not a plain relative path below the root`), { submission: sub.submission_id }, "WARN");
      continue;
    }
    out.push(join(sub.root, rel));
  }
  return out;
}

function changedPaths(before: readonly FileEntry[], after: readonly FileEntry[]): string[] {
  const b = new Map(before.map((f) => [f.path, f.sha256]));
  const a = new Map(after.map((f) => [f.path, f.sha256]));
  const out = new Set<string>();
  for (const [p, h] of a) if (b.get(p) !== h) out.add(p);
  for (const p of b.keys()) if (!a.has(p)) out.add(p);
  return [...out].sort(byCodeUnit);
}
