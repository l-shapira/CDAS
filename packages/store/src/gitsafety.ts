// runGitBytes must preserve arbitrary Git blob bytes; the checked text wrapper would corrupt non-UTF-8 content.
// eslint-disable-next-line no-restricted-imports
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { checkedSpawnSync, describeSpawnFailure, logSwallowed, readTextBounded } from "@cdas/core";

/**
 * The single gate for every git subprocess CDAS runs (doc §5 source binding; no repository code executes before
 * the Stage 8 sandbox). Repository-local git configuration can make git execute repository-chosen commands
 * (fsmonitor, clean/smudge/process filters, external diff/textconv, ssh/askpass/editor/pager), `include`/`includeIf`
 * pull configuration from elsewhere, and hooks run when git writes the index. Before *each* git invocation
 * CDAS locates the repository git would discover (the root itself, any ancestor, or a bare repository), reads its
 * configuration as data, and refuses (fails closed) when anything execution-capable or uninspectable is present.
 * The child gets no inherited GIT_* environment (which could redirect it to another repository or inject
 * configuration) and never takes optional index locks, so status/diff do not write the index.
 */

export class GitSafetyError extends Error {
  readonly code = "GIT_EXECUTION_RISK" as const;
  constructor(message: string) {
    super(`GIT_EXECUTION_RISK: ${message}`);
    this.name = "GitSafetyError";
  }
}

const RISKY = [
  /^core\.fsmonitor$/i, /^core\.hookspath$/i, /^core\.sshcommand$/i, /^core\.askpass$/i, /^core\.editor$/i, /^core\.pager$/i,
  /^core\.gitproxy$/i, /^core\.worktree$/i, /^credential\..*helper$/i, /^pager\..+$/i, /^sequence\.editor$/i,
  /^filter\..+\.(clean|smudge|process)$/i, /^diff\..+\.(command|textconv)$/i, /^diff\.external$/i, /^merge\..+\.driver$/i,
  /^include\.path$/i, /^includeif\..+\.path$/i, /^uploadpack\..*$/i, /^protocol\..+\.allow$/i, /^remote\..+\.(uploadpack|receivepack|vcs)$/i,
];

export interface GitConfigFinding { key: string; line: number }

/**
 * Parse git-config keys (section.[subsection.]name) from text; values are ignored. Handles a key on the same line
 * as its section header. A line after one ending in a backslash may be a value continuation: it is still parsed
 * as a key when it looks like one (a false positive refuses; a miss would not), and accepted otherwise. Any other
 * line that is not a comment, section or key is an error: configuration CDAS cannot read as data is not
 * inspected, so git must not run.
 */
export function gitConfigKeys(text: string): GitConfigFinding[] {
  const out: GitConfigFinding[] = [];
  let section = "";
  let continued = false;
  text.split(/\r?\n/).forEach((raw, i) => {
    const mayContinue = continued;
    continued = /(^|[^\\])(\\\\)*\\$/.test(raw);
    let l = raw.replace(/^\s+/, "");
    if (!l || l.startsWith("#") || l.startsWith(";")) return;
    const s = /^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]/.exec(l);
    if (s) {
      section = s[2] !== undefined ? `${s[1]}.${s[2]}` : s[1]!;
      l = l.slice(s[0].length).replace(/^\s+/, "");
      if (!l || l.startsWith("#") || l.startsWith(";")) return;
    }
    const k = /^([A-Za-z][A-Za-z0-9-]*)\s*(=|$|[#;])/.exec(l);
    if (k && section) { out.push({ key: `${section}.${k[1]}`, line: i + 1 }); return; }
    if (mayContinue) return;
    throw new GitSafetyError(`git configuration line ${i + 1} cannot be parsed as data; refusing to run git`);
  });
  return out;
}

const isBareGitDir = (dir: string): boolean =>
  existsSync(join(dir, "HEAD")) && existsSync(join(dir, "objects")) && existsSync(join(dir, "refs"));

/**
 * The git directory git would use for `root`, found the way git discovers it (`.git` in root or any ancestor, or
 * a directory that is itself a bare repository); null when there is none. Anything that is not a plain directory
 * (gitfile for a worktree/submodule, symlink) is refused: its configuration lives elsewhere.
 */
export function discoverGitDir(root: string): string | null {
  for (let dir = resolve(root); ; dir = dirname(dir)) {
    const dotgit = join(dir, ".git");
    let st;
    try { st = lstatSync(dotgit); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") logSwallowed("gitsafety.discover_git_dir_failed", e, {}, "INFO");  st = null; }
    if (st) {
      if (!st.isDirectory() || st.isSymbolicLink())
        throw new GitSafetyError(`${dotgit} is not a plain directory (worktree/submodule gitfile or symlink): its configuration lives elsewhere and is not inspected; refusing to run git`);
      return dotgit;
    }
    if (isBareGitDir(dir)) return dir;
    if (dirname(dir) === dir) return null;
  }
}

/**
 * Answer the worktree question without asking Git to reject an ordinary
 * directory. `git rev-parse` is only run after repository metadata is found
 * locally, so a source snapshot produces no noisy, expected status-128 errors.
 * Git safety refusals still propagate: metadata that points to a worktree or
 * unsafe repository must never be mistaken for a plain directory.
 */
export function isGitWorkTree(root: string): boolean {
  let gitDir: string | null;
  try { gitDir = discoverGitDir(root); }
  catch (error) {
    // A .git file is how linked worktrees and submodules identify themselves.
    // Its external gitdir is intentionally not followed by this safety layer,
    // but its presence is enough to avoid misclassifying the directory as a
    // plain source snapshot. Any subsequent Git operation will be refused.
    if (error instanceof GitSafetyError && /\.git is not a plain directory/.test(error.message)) return true;
    throw error;
  }
  if (gitDir === null) return false;
  try {
    return runGit(root, ["rev-parse", "--is-inside-work-tree"]).trim() === "true";
  } catch (error) {
    if (error instanceof GitSafetyError) return true;
    return false;
  }
}

function checkConfigFile(path: string): void {
  let st;
  try { st = lstatSync(path); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") logSwallowed("gitsafety.check_config_file_failed", e, {}, "INFO"); return; }
  if (!st.isFile()) throw new GitSafetyError(`${path} is not a regular file; refusing to run git`);
  const risky = gitConfigKeys(readTextBounded(path, 4 * 1024 * 1024)).filter((f) => RISKY.some((r) => r.test(f.key)));
  if (risky.length)
    throw new GitSafetyError(`${path} sets execution-capable keys (${risky.map((r) => `${r.key} line ${r.line}`).join(", ")}); git could execute them. Refusing until the Stage 8 sandbox (remove the keys or review a clean clone)`);
}

/** Throws GitSafetyError if running git for `root` could execute repository-provided commands. */
export function assertGitSafe(root: string): void {
  const gitDir = discoverGitDir(root);
  if (gitDir === null) return;
  if (existsSync(join(gitDir, "commondir")))
    throw new GitSafetyError(`${gitDir} is a linked worktree git directory: its shared configuration lives elsewhere; refusing to run git`);
  checkConfigFile(join(gitDir, "config"));
  checkConfigFile(join(gitDir, "config.worktree"));
  const hooks = join(gitDir, "hooks");
  let hst;
  try { hst = lstatSync(hooks); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") logSwallowed("gitsafety.assert_git_safe_failed", e, {}, "INFO");  hst = null; }
  if (hst) {
    if (!hst.isDirectory()) throw new GitSafetyError(`${hooks} is not a plain directory; refusing to run git`);
    const live = readdirSync(hooks).filter((n) => !n.endsWith(".sample")).sort();
    if (live.length)
      throw new GitSafetyError(`${hooks} contains hooks git could run (${live.join(", ")}); refusing until the Stage 8 sandbox`);
  }
}

/** Non-throwing preflight check: reports whether git is safe to run and reasons when unsafe. */
export function gitSafety(root: string): { safe: boolean; reasons: string[] } {
  const reasons: string[] = [];
  let gitDir: string | null = null;
  try {
    gitDir = discoverGitDir(root);
  } catch (e) {
    if (e instanceof GitSafetyError) {
      reasons.push(e.message.replace(/^GIT_EXECUTION_RISK:\s*/, ""));
      return { safe: false, reasons };
    }
    throw e;
  }
  if (gitDir === null) return { safe: true, reasons: [] };
  if (existsSync(join(gitDir, "commondir"))) {
    reasons.push(`${gitDir} is a linked worktree git directory: its shared configuration lives elsewhere; refusing to run git`);
  }
  for (const cfg of ["config", "config.worktree"]) {
    try {
      checkConfigFile(join(gitDir, cfg));
    } catch (e) {
      if (e instanceof GitSafetyError) {
        reasons.push(e.message.replace(/^GIT_EXECUTION_RISK:\s*/, ""));
      } else {
        throw e;
      }
    }
  }
  const hooks = join(gitDir, "hooks");
  let hst;
  try { hst = lstatSync(hooks); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") logSwallowed("gitsafety.git_safety_failed", e, {}, "INFO");  hst = null; }
  if (hst) {
    if (!hst.isDirectory()) {
      reasons.push(`${hooks} is not a plain directory; refusing to run git`);
    } else {
      const live = readdirSync(hooks).filter((n) => !n.endsWith(".sample")).sort();
      if (live.length) {
        reasons.push(`${hooks} contains hooks git could run (${live.join(", ")}); refusing until the Stage 8 sandbox`);
      }
    }
  }
  return { safe: reasons.length === 0, reasons };
}

/** Child environment: the CDAS process environment without any GIT_* variable. */
function gitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^GIT_/i.test(k)) env[k] = v;
  return env;
}

/** Test seam: counts git subprocesses actually started (each one only after its preflight passed). */
export const gitInvocations = { count: 0 };

/** The only way CDAS runs git: preflight, then a non-locking, environment-isolated subprocess. */
export function runGit(root: string, args: readonly string[]): string {
  assertGitSafe(root);
  gitInvocations.count++;
  const env = gitEnv();
  try {
    const result = checkedSpawnSync("git.command", `running 'git ${args.slice(0, 3).join(" ")}'`, "git", ["--no-optional-locks", "-c", "core.fsmonitor=false", ...args], {
      // Node's default is 1 MB, which a repository with many files overflows (spawnSync git ENOBUFS).
      cwd: root, env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true, maxBuffer: 512 * 1024 * 1024,
    });
    if (!result.ok) throw Object.assign(new Error(result.explanation), { code: result.code, status: result.status, signal: result.signal, stderr: result.stderr });
    return result.stdout;
  } catch (e) { throw explainGitFailure(e, root, env, args); }
}

/** Logs and rethrows a git failure with a sentence that separates "git missing" from "folder missing" from "git said no". */
function explainGitFailure(e: unknown, root: string, env: NodeJS.ProcessEnv, args: readonly string[]): Error {
  const x = e as { code?: unknown; status?: unknown; signal?: unknown; stderr?: unknown };
  const status = typeof x.status === "number" ? x.status : null;
  const sentence = describeSpawnFailure(
    { error: status === null ? (e instanceof Error ? e : new Error(String(e))) : undefined, status, signal: typeof x.signal === "string" ? (x.signal as NodeJS.Signals) : null, stderr: typeof x.stderr === "string" || Buffer.isBuffer(x.stderr) ? x.stderr : null },
    "git", root, env, `running 'git ${args.slice(0, 3).join(" ")}'`);
  logSwallowed("git.command_failed", new Error(sentence), { root, subcommand: args.slice(0, 3).join(" ") }, "ERROR");
  const wrapped = new Error(sentence, { cause: e });
  // Callers that look at the original fields (exit status, stderr, error code) still find them.
  Object.assign(wrapped, { ...(typeof x.code === "string" ? { code: x.code } : {}), ...(status !== null ? { status } : {}), ...(x.stderr !== undefined ? { stderr: x.stderr } : {}) });
  return wrapped;
}

/** Same as runGit, but returns the raw bytes (blob contents must not be decoded). */
export function runGitBytes(root: string, args: readonly string[], maxBuffer = 64 * 1024 * 1024): Buffer {
  assertGitSafe(root);
  gitInvocations.count++;
  const env = gitEnv();
  try {
    return execFileSync("git", ["--no-optional-locks", "-c", "core.fsmonitor=false", ...args], {
      cwd: root, env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true, maxBuffer,
    });
  } catch (e) { throw explainGitFailure(e, root, env, args); }
}
