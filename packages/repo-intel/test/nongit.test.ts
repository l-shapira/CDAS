import { describe, expect, it, vi } from "vitest";

// Each case binds and hashes a real directory; keep generous headroom for loaded machines.
vi.setConfig({ testTimeout: 90000 });
import {
  assessFreshness, CONTEXT_SCHEMA, REVISION_PAIR_REQUIRES_GIT, ReviewContextSchema, RevisionPairRequiresGitError, runContext,
  type ContextOptions,
} from "../src/index.js";
import { fixtureRepo, git, tempDir, write } from "./fixtures.js";

/**
 * Non-Git local source support: F1 (baseline freshness is independent of binding currency), F2 (dirty is true/false/null),
 * F3 (a revision pair on a non-Git directory is CDAS_REVISION_PAIR_REQUIRES_GIT). Git-backed behavior is the control.
 */

const FILES: Record<string, string> = {
  "package.json": JSON.stringify({ name: "app", version: "1.0.0" }),
  "src/util.ts": "export function fmt(x: number): string {\n  return String(x);\n}\n",
  "src/service.ts": "import { fmt } from \"./util\";\nexport function total(a: number): string {\n  return fmt(a);\n}\n",
};

const plain = (extra: Record<string, string> = {}): string => { const r = tempDir("plain"); write(r, { ...FILES, ...extra }); return r; };
const repo = (extra: Record<string, string> = {}): string => fixtureRepo({ ...FILES, ...extra });
const run = (root: string, o: Partial<ContextOptions> = {}): ReturnType<typeof runContext> => runContext(root, { diff: { mode: "working_tree" }, ...o });
const gap = (r: ReturnType<typeof runContext>, area: string) => r.envelope.known_gaps.find((g) => g.area === area);

describe("F1: baseline freshness is separate from binding currency", () => {
  it("a valid non-Git source directory: binding CURRENT, baseline UNAVAILABLE with the reason, diff.manifest gap preserved", () => {
    const r = run(plain());
    const e = r.envelope;
    expect(e.schema).toBe("cdas.review_context.v2");
    expect(CONTEXT_SCHEMA).toBe("cdas.review_context.v2");
    expect(e.freshness.status).toBe("CURRENT");
    expect(e.freshness.baseline.status).toBe("UNAVAILABLE");
    expect(e.freshness.baseline.reason).toMatch(/no Git metadata/);
    expect(e.diff.status).toBe("UNAVAILABLE");
    expect(gap(r, "diff.manifest")).toMatchObject({ status: "NOT_PERFORMED" });
    expect(gap(r, "diff.manifest")!.reason).toMatch(/a complete review claim is blocked/);
    // The analysis itself ran: source was bound and read.
    expect(e.source.files_bound).toBeGreaterThan(0);
    expect(e.source.repo.vcs).toBe("none");
  });

  it("a Git work tree with a complete diff: baseline AVAILABLE with no reason; every Git field as before", () => {
    const e = run(repo()).envelope;
    expect(e.freshness.status).toBe("CURRENT");
    expect(e.freshness.baseline).toEqual({ status: "AVAILABLE", reason: null });
    expect(e.diff.status).toBe("COMPLETE");
    expect(e.source.repo.vcs).toBe("git");
    expect(e.source.head).not.toBeNull();
  });

  it("baseline is AVAILABLE only when the diff is COMPLETE, and UNAVAILABLE always carries a reason (property over fixtures)", () => {
    const noCommit = tempDir("nocommit");
    git(noCommit, "init", "-q");
    write(noCommit, FILES);
    const cases: ContextOptions["diff"][] = [{ mode: "working_tree" }, { mode: "working_tree", base: "does-not-exist" }];
    const roots = [plain(), repo(), noCommit];
    const seen = new Set<string>();
    for (const root of roots) {
      for (const diff of cases) {
        const e = run(root, { diff }).envelope;
        seen.add(`${e.diff.status}:${e.freshness.baseline.status}`);
        expect(e.freshness.baseline.status === "AVAILABLE").toBe(e.diff.status === "COMPLETE");
        if (e.freshness.baseline.status === "UNAVAILABLE") expect(e.freshness.baseline.reason!.length).toBeGreaterThan(0);
        expect(e.freshness.status).toBe("CURRENT");
      }
    }
    expect(seen).toContain("COMPLETE:AVAILABLE");
    expect(seen).toContain("UNAVAILABLE:UNAVAILABLE");
  });

  it("the schema itself refuses AVAILABLE with a reason, UNAVAILABLE without one, and a missing baseline", () => {
    const e = run(plain()).envelope;
    const withBaseline = (baseline: unknown) => ReviewContextSchema.safeParse({ ...e, freshness: { ...e.freshness, baseline } });
    expect(withBaseline(e.freshness.baseline).success).toBe(true);
    expect(withBaseline({ status: "AVAILABLE", reason: "x" }).success).toBe(false);
    expect(withBaseline({ status: "UNAVAILABLE", reason: null }).success).toBe(false);
    expect(withBaseline({ status: "UNAVAILABLE", reason: "" }).success).toBe(false);
    expect(withBaseline(undefined).success).toBe(false);
  });

  it("a genuinely stale non-Git subject still fails closed: baseline UNAVAILABLE does not make a current binding stale, nor a changed one fresh", () => {
    const root = plain();
    const first = run(root);
    expect(assessFreshness(first.envelope, first.binding)).toEqual({ fresh: true, reasons: [] });
    write(root, { "src/util.ts": "export function fmt(x: number): string {\n  return `${x}`;\n}\n" });
    const second = run(root);
    const verdict = assessFreshness(first.envelope, second.binding);
    expect(verdict.fresh).toBe(false);
    expect(verdict.reasons.join(" ")).toMatch(/subject changed/);
    expect(second.envelope.digest).not.toBe(first.envelope.digest);
  });

  it("the baseline is part of the envelope digest and the digest is deterministic for non-Git and Git targets", () => {
    const a = plain(), b = plain();
    expect(run(a).envelope.digest).toBe(run(a).envelope.digest);
    expect(run(a).envelope.source.subject_hash).toBe(run(b).envelope.source.subject_hash);
    const g1 = repo(), g2 = repo();
    expect(run(g1).envelope.source.binding_hash).toBe(run(g2).envelope.source.binding_hash);
    expect(run(g1).envelope.digest).toBe(run(g1).envelope.digest);
  });
});

describe("F2: dirty state is never inferred", () => {
  it("non-Git: dirty is null in the envelope, and an explicit source.dirty gap says unknown is not clean", () => {
    const r = run(plain());
    expect(r.envelope.source.dirty).toBeNull();
    expect(r.binding.dirty).toBeNull();
    expect(gap(r, "source.dirty")).toMatchObject({ status: "NOT_PERFORMED" });
    expect(gap(r, "source.dirty")!.reason).toMatch(/unknown/);
    expect(gap(r, "source.dirty")!.reason).toMatch(/not reported as clean/);
  });

  it("Git clean is false (positively established) and carries no dirty gap", () => {
    const r = run(repo());
    expect(r.envelope.source.dirty).toBe(false);
    expect(gap(r, "source.dirty")).toBeUndefined();
  });

  it("Git with an uncommitted change is true", () => {
    const root = repo();
    write(root, { "src/util.ts": "export function fmt(x: number): string {\n  return x + \"\";\n}\n" });
    const r = run(root);
    expect(r.envelope.source.dirty).toBe(true);
    expect(gap(r, "source.dirty")).toBeUndefined(); // the gap is for unknown; a dirty tree is stated by the value itself
  });

  it("a Git repository with no commit: actual behavior pinned, unchanged: dirty = true, manifest unavailable", () => {
    const root = tempDir("nocommit");
    git(root, "init", "-q");
    write(root, FILES);
    const r = run(root);
    expect(r.envelope.source.repo.vcs).toBe("git");
    expect(r.envelope.source.head).toBeNull();
    expect(r.envelope.source.dirty).toBe(true);
    expect(r.envelope.diff.status).toBe("UNAVAILABLE");
    expect(r.envelope.freshness.baseline.status).toBe("UNAVAILABLE");
  });
});

describe("F3: revision_pair requires Git", () => {
  it("a non-Git directory is refused with the typed CDAS_REVISION_PAIR_REQUIRES_GIT error carrying the requested refs", () => {
    const root = plain();
    let err: unknown;
    try { run(root, { diff: { mode: "revision_pair", base: "v1.0", head: "HEAD" } }); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(RevisionPairRequiresGitError);
    expect(err).toMatchObject({ code: "CDAS_REVISION_PAIR_REQUIRES_GIT", base: "v1.0", head: "HEAD" });
    expect(REVISION_PAIR_REQUIRES_GIT).toBe("CDAS_REVISION_PAIR_REQUIRES_GIT");
    const msg = (err as Error).message;
    expect(msg).toMatch(/^CDAS_REVISION_PAIR_REQUIRES_GIT:/);
    expect(msg).not.toMatch(/^INVALID_ARGUMENT/);
    expect(msg).toContain("v1.0");
    expect(msg).toMatch(/no comparison was performed/);
  });

  it("no envelope is produced: nothing is fabricated for the request (HEAD -> HEAD included)", () => {
    const root = plain();
    const result = (() => { try { return { env: run(root, { diff: { mode: "revision_pair", base: "HEAD", head: "HEAD" } }) }; } catch (e) { return { err: e }; } })();
    expect(result).not.toHaveProperty("env");
    expect((result as { err: Error }).err).toBeInstanceOf(RevisionPairRequiresGitError);
  });

  it("working_tree analysis of the same non-Git directory is unaffected", () => {
    const root = plain();
    const r = run(root);
    expect(r.envelope.diff.mode).toBe("working_tree");
    expect(r.envelope.diff.status).toBe("UNAVAILABLE");
    expect(r.envelope.source.files_bound).toBeGreaterThan(0);
  });

  it("Git-backed revision pairs are unchanged: HEAD -> HEAD is COMPLETE with zero files; a real pair lists the change", () => {
    const root = repo();
    const same = run(root, { diff: { mode: "revision_pair", base: "HEAD", head: "HEAD" } }).envelope;
    expect(same.diff.status).toBe("COMPLETE");
    expect(same.diff.files).toEqual([]);
    expect(same.diff.head_matches_checkout).toBe(true);
    expect(same.freshness.baseline).toEqual({ status: "AVAILABLE", reason: null });
    write(root, { "src/util.ts": "export function fmt(x: number): string {\n  return `${x}`;\n}\n" });
    git(root, "commit", "-qam", "second");
    const pair = run(root, { diff: { mode: "revision_pair", base: "HEAD~1", head: "HEAD" } }).envelope;
    expect(pair.diff.status).toBe("COMPLETE");
    expect(pair.diff.files.map((f) => f.path)).toEqual(["src/util.ts"]);
  });

  it("an unknown ref in a Git repository keeps its existing behavior (not the new error)", () => {
    const root = repo();
    const e = run(root, { diff: { mode: "revision_pair", base: "no-such-ref", head: "HEAD" } }).envelope;
    expect(e.diff.status).toBe("UNAVAILABLE");
    expect(e.freshness.baseline.status).toBe("UNAVAILABLE");
  });
});
