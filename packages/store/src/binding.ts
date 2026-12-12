import { createHash } from "node:crypto";
import { closeSync, existsSync, lstatSync, openSync, readSync, readdirSync, readlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { DEFAULT_LIMITS, enforceLimit, enforceValueLimits, hashJson, isCodebaseEntry, /* unused: isCodebaseFile, */ nativeBuildOutput, sha256Hex, type Limits } from "@cdas/core";
import { GitSafetyError, gitSafety, isGitWorkTree as detectGitWorkTree, runGit } from "./gitsafety.js";
import { inScope, normalizeInRoot } from "./scope.js";
import { BINDING_SCHEMA, SourceBindingSchema, type ScopeSpec, type SourceBinding, type StoredBinding } from "./schemas.js";

/**
 * Source binding (doc §5, §48.1): fingerprint the exact reviewed subject.
 * git (when present) supplies repo identity and base/head trees; every allowlisted, in-scope file is hashed,
 * so the reviewed codebase subject is bound byte-for-byte. Every git subprocess goes through `runGit` (gitsafety.ts);
 * when git is unsafe, a refused repository is bound from the files on disk, with the reason recorded in
 * env.git_skipped.
 */

export interface BindingInput {
  root: string;
  scope: ScopeSpec;
  /** Base ref for the changed-file manifest (git only). Default: HEAD. */
  baseRef?: string;
  components: SourceBinding["components"];
  tools: SourceBinding["tools"];
  env: Record<string, string>;
  /** Default: DEFAULT_LIMITS. Breaches throw LimitExceededError; nothing is truncated. */
  limits?: Limits;
}

const git = runGit;

/** Swallow ordinary git failures only; a safety refusal always propagates. */
function rethrowSafety(e: unknown): void {
  if (e instanceof GitSafetyError) throw e;
}

function gitZ(root: string, args: string[]): string[] {
  return git(root, [...args, "-z"]).split("\0").filter((x) => x.length > 0);
}

function isGitWorkTree(root: string): boolean {
  try {
    return detectGitWorkTree(root);
  } catch (e) {
    rethrowSafety(e);
    // Never silently downgrade a git repo to an unversioned directory.
    if ((e as NodeJS.ErrnoException).code === "ENOENT" && existsSync(join(root, ".git")))
      throw new Error("computeBinding: git executable not found but root is a git repository");
    return false;
  }
}

function hasCommit(root: string): boolean {
  try {
    git(root, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]);
    return true;
  } catch (e) {
    rethrowSafety(e);
    return false;
  }
}

/**
 * .gitignore does not define review scope. Files are first restricted by the shared codebase file-type allowlist, then by the caller's
 * path scope; accepted ignored files remain included except inside dependency, build-output and tool-cache folders.
 * (Credential-named files are still never copied into a container; that rule is separate and lives where the workspace is made.)
 */
export const GENERATED_FOLDERS: ReadonlySet<string> = new Set(["node_modules", "bin", "obj", ".vs", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".gradle", ".idea"]);
const IGNORED_BUILD_FOLDERS = new Set([...GENERATED_FOLDERS, "dist"]);
const inGeneratedFolder = (path: string): boolean => path.split("/").some((seg) => IGNORED_BUILD_FOLDERS.has(seg));

/**
 * Files in a bin or obj folder at or below a folder holding a .NET project file: output of an earlier build (often a stale or
 * Windows-built copy of the code and its dependencies). A bin folder anywhere else (a Node package's scripts) is source and stays.
 */
export function dotnetBuildOutput(paths: readonly string[]): string[] {
  const projectDirs = new Set(paths.filter((p) => /\.(cs|fs|vb)proj$/i.test(p)).map((p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "")));
  if (!projectDirs.size) return [];
  return paths.filter((p) => {
    const segs = p.split("/");
    return segs.slice(0, -1).some((s, i) => (s === "bin" || s === "obj") && [...projectDirs].some((d) => d === "" || segs.slice(0, i).join("/") === d || segs.slice(0, i).join("/").startsWith(`${d}/`)));
  });
}

/** Symlinks are not followed (no escape from root); they are bound by their link text instead. */
function walk(root: string, rel = "", out: string[] = [], skip?: ReadonlySet<string>): string[] {
  for (const n of readdirSync(join(root, rel))) {
    if (n === ".git" || skip?.has(n)) continue;
    const r = rel ? `${rel}/${n}` : n;
    if (lstatSync(join(root, r)).isDirectory()) walk(root, r, out, skip);
    else out.push(r);
  }
  return out;
}

/** Files git ignores that the review and build may still need, of any size. `--directory` keeps git from listing every file of a huge ignored folder. */
export function ignoredButNeeded(root: string): string[] {
  const found: string[] = [];
  for (const entry of gitZ(root, ["ls-files", "--others", "--ignored", "--exclude-standard", "--directory"])) {
    if (entry.endsWith("/")) {
      const dir = entry.slice(0, -1);
      if (!inGeneratedFolder(dir)) walk(root, dir, found, IGNORED_BUILD_FOLDERS);
    } else if (!inGeneratedFolder(entry)) found.push(entry);
  }
  return found;
}

/** Exactly how the binding hashes a file; sensors reuse it to prove the disk still matches the bound subject. */
export function fileHash(root: string, path: string, _limits?: Limits): string {
  if (normalizeInRoot(root, dirname(path)) === null) throw new Error(`SCOPE_DENIED: bound file parent escapes the supplied root: ${path}`);
  const abs = join(root, path);
  const st = lstatSync(abs);
  if (st.isSymbolicLink()) return sha256Hex(`symlink:${readlinkSync(abs)}`);
  if (!st.isFile()) throw new Error(`SCOPE_DENIED: bound path is not a regular file: ${path}`);
  const hash = createHash("sha256");
  const fd = openSync(abs, "r");
  try {
    const CHUNK_SIZE = 1024 * 1024; // 1 MiB
    const buf = Buffer.alloc(CHUNK_SIZE);
    let bytesRead = 0;
    while ((bytesRead = readSync(fd, buf, 0, CHUNK_SIZE, null)) > 0) {
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function computeBinding(input: BindingInput): SourceBinding {
  const { root, scope } = input;
  const safety = gitSafety(root);
  const limits = input.limits ?? DEFAULT_LIMITS;
  enforceLimit(limits, "maxScopePatterns", scope.allow.length + scope.deny.length + scope.tools.length, "binding scope");
  for (const g of [...scope.allow, ...scope.deny]) enforceLimit(limits, "maxPathLength", g.length, "binding scope pattern");
  enforceValueLimits(limits, { components: input.components, tools: input.tools, env: input.env, baseRef: input.baseRef ?? null }, "binding input");

  const env: Record<string, string> = safety.safe
    ? { ...input.env }
    : { ...input.env, git_skipped: safety.reasons.join(" | ") };

  let repo: SourceBinding["repo"] = { vcs: "none", identity: "none" };
  let base: SourceBinding["base"] = null;
  let head: SourceBinding["head"] = null;
  let candidates: string[];
  let changed: string[] = [];

  if (safety.safe && isGitWorkTree(root)) {
    let identity = "local";
    try { identity = git(root, ["config", "--get", "remote.origin.url"]).trim() || "local"; } catch (e) { rethrowSafety(e); /* no remote */ }
    repo = { vcs: "git", identity };
    candidates = [...gitZ(root, ["ls-files", "--cached", "--others", "--exclude-standard"]), ...ignoredButNeeded(root)];
    const untracked = gitZ(root, ["ls-files", "--others", "--exclude-standard"]);
    if (hasCommit(root)) {
      const ref = input.baseRef ?? "HEAD";
      const rev = (spec: string): string => git(root, ["rev-parse", "--verify", spec]).trim();
      head = { commit: rev("HEAD^{commit}"), tree: rev("HEAD^{tree}") };
      base = { ref, commit: rev(`${ref}^{commit}`), tree: rev(`${ref}^{tree}`) };
      changed = [...gitZ(root, ["diff", "--no-ext-diff", "--no-textconv", "--name-only", "--relative", base.commit]), ...untracked];
    } else {
      changed = [...candidates];
    }
  } else {
    candidates = walk(root);
  }

  // The shared codebase allowlist is the subject boundary for every binding, Git and non-Git alike.
  // In particular, do this before build-output detection, file hashing, and the maxFiles limit so
  // artifacts and data files cannot enter the review identity or consume its file budget.
  candidates = [...new Set(candidates)].filter((p) => isCodebaseEntry(root, p));
  changed = [...new Set(changed)].filter((p) => isCodebaseEntry(root, p));

  const buildOutput = new Set([...dotnetBuildOutput(candidates), ...nativeBuildOutput(candidates)]);
  if (buildOutput.size) env.build_output_skipped = `${buildOutput.size} files in earlier build output (bin/obj below a .NET project; build, out, Debug, Release, x64 and similar below a C/C++ project) are not reviewed`;
  let filteredCandidates = [...new Set(candidates)]
    .filter((p) => !buildOutput.has(p) && inScope(scope, p) && existsSync(join(root, p)))
    .sort(byCodeUnit);
  let filteredChanged = [...new Set(changed)].filter((p) => !buildOutput.has(p) && inScope(scope, p)).sort(byCodeUnit);

  if (filteredCandidates.length > limits.maxFiles) {
    const total = filteredCandidates.length;
    filteredCandidates = filteredCandidates.slice(0, limits.maxFiles);
    env.files_over_limit = `${total} candidate files; first ${limits.maxFiles} bound`;
  }
  if (filteredChanged.length > limits.maxFiles) {
    const total = filteredChanged.length;
    filteredChanged = filteredChanged.slice(0, limits.maxFiles);
    if (!env.files_over_limit) {
      env.files_over_limit = `${total} changed files; first ${limits.maxFiles} bound`;
    }
  }

  for (const p of [...filteredCandidates, ...filteredChanged]) enforceLimit(limits, "maxPathLength", p.length, `binding path ${p.slice(0, 80)}`);
  const files = filteredCandidates.map((path) => ({ path, sha256: fileHash(root, path, limits) }));
  const changed_files = filteredChanged;

  // null = unknown: without Git there is no baseline to be dirty against, and "no changes detected" is not "clean".
  // A Git repository with no commit yet stays `true` (pinned by test; unchanged from v1).
  const dirty: boolean | null = repo.vcs !== "git" ? null
    : head !== null ? gitZ(root, ["status", "--porcelain", "--untracked-files=all"]).length > 0
      : true;

  const subject_hash = hashJson({ repo, base, head, files, changed_files });
  const binding: SourceBinding = {
    schema: BINDING_SCHEMA, repo, base, head, dirty, files, changed_files,
    components: input.components,
    tools: [...input.tools].sort((a, b) => byCodeUnit(a.name, b.name)),
    env, scope, limits: { ...limits }, subject_hash,
  };
  return SourceBindingSchema.parse(binding);
}

export const toolchainHash = (b: StoredBinding): string => hashJson(b.tools);
/** Hash of the binding exactly as it is (v1 stays its v1 value; the schema id is part of what is hashed). */
export const bindingHash = (b: StoredBinding): string => hashJson(b);
