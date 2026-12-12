import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fixedClock, sha256Hex } from "@cdas/core";
import {
  RunStore, assertGitSafe, runGit, runGitBytes, gitSafety, computeBinding, gitConfigKeys, gitInvocations, GitSafetyError, type ScopeSpec, type SourceBinding,
} from "../src/index.js";
import { fixtureRepo, git, tempDir } from "./helpers.js";

/**
 * Stage 4a correction: the git preflight runs at the authoritative boundary (every git subprocess, so binding
 * creation and re-binding for verification), refuses before git is invoked, and leaves no partial state.
 */

const scope: ScopeSpec = { allow: ["**"], deny: [], tools: ["read"] };
const bind = (root: string): SourceBinding => computeBinding({
  root, scope, components: { rule_set: "rs", policy: "p", context: "c", config: "cfg" },
  tools: [{ name: "git", version: "fixture" }], env: { os: "test" },
});
const T = "2026-01-01T00:00:00.000Z";
const SENTINEL = "PWNED";
const EVIL = `node -e "require('fs').writeFileSync('${SENTINEL}','')"`;

const append = (path: string, text: string): void => writeFileSync(path, `${existsSync(path) ? readFileSync(path, "utf8") : ""}${text}`);

/** Every file under dir with its hash: proves "nothing was written" byte-for-byte. */
function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string): void => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out[relative(dir, p)] = sha256Hex(readFileSync(p));
    }
  };
  walk(dir);
  return out;
}

/** Asserts `f` is refused with GIT_EXECUTION_RISK and that no git subprocess started. */
function refusedBeforeGit(f: () => unknown): GitSafetyError {
  const before = gitInvocations.count;
  let err: unknown = null;
  try { f(); } catch (e) { err = e; }
  expect(err).toBeInstanceOf(GitSafetyError);
  expect((err as GitSafetyError).message).toMatch(/^GIT_EXECUTION_RISK: /);
  expect(gitInvocations.count).toBe(before);
  return err as GitSafetyError;
}

const repo = (): string => fixtureRepo({ "src/a.ts": "export const a = 1;\n" });

describe("git config is read as data, failing closed", () => {
  it("finds keys on section-header lines, after comment lines ending in a backslash, and in old-style subsections", () => {
    expect(gitConfigKeys("[core] fsmonitor = x\n").map((k) => k.key)).toEqual(["core.fsmonitor"]);
    expect(gitConfigKeys("[core]\n# note \\\n\tfsmonitor = x\n").map((k) => k.key)).toEqual(["core.fsmonitor"]);
    expect(gitConfigKeys("[filter.x]\n\tclean = y\n").map((k) => k.key)).toEqual(["filter.x.clean"]);
    expect(gitConfigKeys("[alias]\n\tst = status \\\n  --short\n").map((k) => k.key)).toEqual(["alias.st"]);
  });
  it("refuses configuration it cannot parse", () => {
    expect(() => gitConfigKeys("[core]\n!!! not config\n")).toThrow(GitSafetyError);
    expect(() => gitConfigKeys("bare = true\n")).toThrow(GitSafetyError); // key outside any section
  });
});

describe("computeBinding degrades unsafe repositories to non-git before invoking git", () => {
  const cases: [string, (root: string) => string, RegExp][] = [
    ["core.fsmonitor in .git/config", (r) => { append(join(r, ".git", "config"), `[core]\n\tfsmonitor = ${EVIL}\n`); return r; }, /core\.fsmonitor/],
    ["key on the section-header line", (r) => { append(join(r, ".git", "config"), `[core] fsmonitor = ${EVIL}\n`); return r; }, /core\.fsmonitor/],
    ["filter driver", (r) => { append(join(r, ".git", "config"), `[filter "x"]\n\tclean = ${EVIL}\n`); return r; }, /filter\.x\.clean/],
    ["include.path", (r) => { append(join(r, ".git", "config"), "[include]\n\tpath = ../evil.config\n"); return r; }, /include\.path/],
    ["config.worktree", (r) => { writeFileSync(join(r, ".git", "config.worktree"), `[core]\n\tfsmonitor = ${EVIL}\n`); return r; }, /core\.fsmonitor/],
    ["unparseable config", (r) => { append(join(r, ".git", "config"), "!!! not config\n"); return r; }, /cannot be parsed as data/],
    ["live hook (index writes run hooks)", (r) => { writeFileSync(join(r, ".git", "hooks", "post-index-change"), `#!/bin/sh\n${EVIL}\n`); return r; }, /contains hooks/],
    ["linked-worktree commondir", (r) => { writeFileSync(join(r, ".git", "commondir"), "../elsewhere\n"); return r; }, /linked worktree/],
    ["ancestor repository discovered from a subdirectory root", (r) => { append(join(r, ".git", "config"), `[core]\n\tfsmonitor = ${EVIL}\n`); return join(r, "src"); }, /core\.fsmonitor/],
  ];
  it.each(cases)("%s", (_name, tamper, expectedReason) => {
    const r = repo();
    const root = tamper(r);
    const before = gitInvocations.count;
    const b = bind(root);
    expect(gitInvocations.count).toBe(before);
    expect(b.repo.vcs).toBe("none");
    expect(b.env.git_skipped).toMatch(expectedReason);
    expect(existsSync(join(root, SENTINEL))).toBe(false);
    expect(existsSync(join(r, SENTINEL))).toBe(false);
  });

  it.each(cases)("runGit and runGitBytes refuse before starting git: %s", (_name, tamper, expectedReason) => {
    const r = repo();
    const root = tamper(r);
    expect(refusedBeforeGit(() => assertGitSafe(root)).message).toMatch(expectedReason);
    expect(refusedBeforeGit(() => runGit(root, ["status"])).message).toMatch(expectedReason);
    expect(refusedBeforeGit(() => runGitBytes(root, ["status"])).message).toMatch(expectedReason);
    expect(existsSync(join(root, SENTINEL))).toBe(false);
    expect(existsSync(join(r, SENTINEL))).toBe(false);
  });

  it(".git that is a gitfile (worktree/submodule link)", () => {
    const root = tempDir("gitfile");
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "a.ts"), "x\n");
    writeFileSync(join(root, ".git"), "gitdir: ../elsewhere/.git\n");
    const before = gitInvocations.count;
    const b = bind(root);
    expect(gitInvocations.count).toBe(before);
    expect(b.repo.vcs).toBe("none");
    expect(b.env.git_skipped).toMatch(/worktree\/submodule gitfile/);
  });

  it("a bare repository root with execution-capable configuration", () => {
    const root = tempDir("bare");
    git(root, "init", "-q", "--bare");
    append(join(root, "config"), `[core]\n\tfsmonitor = ${EVIL}\n`);
    const before = gitInvocations.count;
    const b = bind(root);
    expect(gitInvocations.count).toBe(before);
    expect(b.repo.vcs).toBe("none");
    expect(b.env.git_skipped).toMatch(/core\.fsmonitor/);
  });
});

describe("refusal leaves no binding or review state behind", () => {
  it("unsafe repository binds as non-git and creates run without executing git", () => {
    const r = repo();
    append(join(r, ".git", "config"), `[core]\n\tfsmonitor = ${EVIL}\n`);
    const storeDir = tempDir("store");
    const store = new RunStore(storeDir, fixedClock(T));
    const before = gitInvocations.count;
    const b = bind(r);
    expect(gitInvocations.count).toBe(before);
    expect(b.repo.vcs).toBe("none");
    expect(b.env.git_skipped).toMatch(/core\.fsmonitor/);
    const { run_id: id } = store.createRun({ binding: b, reviewRoot: r, mode: "SOURCE_ONLY" });
    expect(store.state(id).phase).toBe("DISCOVER");
    expect(existsSync(join(r, SENTINEL))).toBe(false);
  });

  it("verification (re-binding for completePhase) fails closed with STALE_SUBJECT when repo becomes unsafe", () => {
    const r = repo();
    const storeDir = tempDir("store");
    const store = new RunStore(storeDir, fixedClock(T));
    const { run_id: id } = store.createRun({ binding: bind(r), reviewRoot: r, mode: "SOURCE_ONLY" });
    const d = store.directive(id);
    if (d.kind !== "RUN_PHASE") throw new Error("expected RUN_PHASE");
    const before = snapshot(storeDir);
    append(join(r, ".git", "config"), `[core]\n\tfsmonitor = ${EVIL}\n`);
    expect(() => store.completePhase(id, {
      phase: d.phase, iteration: d.iteration, status: "COMPLETED", open_findings: 0, reason: "ok", started: T, evidence: [], current: bind(r),
    })).toThrow(/STALE_SUBJECT/);
    expect(store.state(id).phase).toBe(d.phase);
    // The refusal is audited (nothing fails silently); every other file is byte-for-byte unchanged.
    const auditRel = join("runs", id, "audit.jsonl");
    const after = snapshot(storeDir);
    expect({ ...after, [auditRel]: "" }).toEqual({ ...before, [auditRel]: "" });
    const audit = readFileSync(join(storeDir, auditRel), "utf8").trim().split("\n");
    expect(JSON.parse(audit.at(-1)!)).toMatchObject({ kind: "REJECTED", data: { op: `completePhase:${d.phase}`, code: "STALE_SUBJECT" } });
    expect(existsSync(join(storeDir, "runs", id, "receipts"))).toBe(false);
    expect(existsSync(join(r, SENTINEL))).toBe(false);
  });
});

describe("gitSafety inspection without throwing", () => {
  it("detects pre-commit hook without throwing", () => {
    const r = repo();
    writeFileSync(join(r, ".git", "hooks", "pre-commit"), "#!/bin/sh\nexit 1\n");
    const res = gitSafety(r);
    expect(res.safe).toBe(false);
    expect(res.reasons.some((x) => x.includes("pre-commit"))).toBe(true);
  });

  it("detects core.fsmonitor without throwing", () => {
    const r = repo();
    append(join(r, ".git", "config"), "[core]\n\tfsmonitor = true\n");
    const res = gitSafety(r);
    expect(res.safe).toBe(false);
    expect(res.reasons.some((x) => x.includes("core.fsmonitor"))).toBe(true);
  });

  it("detects gitfile without throwing", () => {
    const root = tempDir("gitfile-direct");
    writeFileSync(join(root, ".git"), "gitdir: ../elsewhere\n");
    const res = gitSafety(root);
    expect(res.safe).toBe(false);
    expect(res.reasons.some((x) => x.includes("worktree/submodule gitfile"))).toBe(true);
  });

  it("detects unparseable config without throwing", () => {
    const r = repo();
    append(join(r, ".git", "config"), "!!! not config\n");
    const res = gitSafety(r);
    expect(res.safe).toBe(false);
    expect(res.reasons.some((x) => x.includes("cannot be parsed as data"))).toBe(true);
  });
});

describe("safe repositories bind as before", () => {
  it("a clean clone (only .sample hooks) binds through git", () => {
    const r = repo();
    expect(readdirSync(join(r, ".git", "hooks")).every((n) => n.endsWith(".sample"))).toBe(true);
    expect(() => assertGitSafe(r)).not.toThrow();
    const before = gitInvocations.count;
    const b = bind(r);
    expect(gitInvocations.count).toBeGreaterThan(before);
    expect(b.repo.vcs).toBe("git");
    expect(b.head?.commit).toBe(git(r, "rev-parse", "HEAD").trim());
    expect(b.files.map((f) => f.path)).toEqual(["src/a.ts"]);
    expect(b.dirty).toBe(false);
  });

  it("inherited GIT_* environment cannot redirect git to another repository", () => {
    const r = repo();
    const other = fixtureRepo({ "other.txt": "different\n" });
    const saved = process.env.GIT_DIR;
    process.env.GIT_DIR = join(other, ".git");
    try {
      const b = bind(r);
      expect(b.head?.commit).toBe(git(r, "rev-parse", "HEAD").trim());
      expect(b.files.map((f) => f.path)).toEqual(["src/a.ts"]);
    } finally {
      if (saved === undefined) delete process.env.GIT_DIR; else process.env.GIT_DIR = saved;
    }
  });

  it("a non-git directory binds by file walk without invoking git unsafely", () => {
    const root = tempDir("plain");
    writeFileSync(join(root, "a.txt"), "x\n");
    expect(bind(root).repo.vcs).toBe("none");
  });
});
