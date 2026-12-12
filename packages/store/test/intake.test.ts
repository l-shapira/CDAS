import { describe, expect, it } from "vitest";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fixedClock, sha256Hex } from "@cdas/core";
import { addToHashIndex, buildHashIndex, captureTree, checkHash, IntakeError, IntakeStore } from "../src/index.js";
import { fixtureRepo, git, tempDir, write } from "./helpers.js";

/** Stage 9d intake contract: capture -> report -> unsigned acknowledgment -> frozen identity (D10-D13, R1, R2). */

const T = "2026-10-14T00:00:00.000Z";
const store = (): IntakeStore => new IntakeStore(tempDir("intake-store"), fixedClock(T));
const code = (f: () => unknown): string => {
  try { f(); } catch (e) { if (e instanceof IntakeError) return e.code; throw e; }
  return "NO_ERROR";
};
const h = (s: string): string => sha256Hex(s);

describe("hash index (HashDuplicateChecker pattern)", () => {
  it("first claim wins, blank hashes are skipped, the candidate is never added by a check", () => {
    const idx = buildHashIndex([
      { sha256: h("x").toUpperCase(), label: "a", location: "L" }, { sha256: h("x"), label: "b", location: "L" }, { sha256: "  ", label: "c", location: "L" },
    ]);
    expect(idx.size).toBe(1);
    expect(checkHash(idx, { sha256: h("x"), label: "z", location: "M" })).toMatchObject({ existing_label: "a", sha256: h("x") });
    expect(checkHash(idx, { sha256: "", label: "z", location: "M" })).toBeNull();
    expect(checkHash(idx, { sha256: h("y"), label: "z", location: "M" })).toBeNull();
    expect(idx.size).toBe(1);
    addToHashIndex(idx, { sha256: h("y"), label: "z", location: "M" });
    expect(idx.size).toBe(2);
  });
  it("suppresses a self-match (same label and location) only", () => {
    const idx = buildHashIndex([{ sha256: h("x"), label: "a", location: "L" }]);
    expect(checkHash(idx, { sha256: h("x"), label: "a", location: "L" })).toBeNull();
    expect(checkHash(idx, { sha256: h("x"), label: "a", location: "other" })).not.toBeNull();
    expect(checkHash(idx, { sha256: h("x"), label: "A", location: "L" })).not.toBeNull(); // labels are case-sensitive
  });
});

describe("captureTree scope (R2)", () => {
  it("classifies every file: included, dependencies, ignored, excluded .git and CDAS-owned dirs with counts", () => {
    const root = fixtureRepo({ "src/a.js": "a\n", ".gitignore": "node_modules/\ndist/\nscratch/\n" });
    write(root, { "node_modules/p/index.js": "p\n", "bin/out.dll": "o\n", "dist/out.js": "d\n", "scratch/w/x": "1", "scratch/w/y": "2", "new.js": "n\n" });
    const t = captureTree(root, { cdasOwned: [join(root, "scratch")] });
    expect(t.included.files.map((f) => f.path)).toEqual([".gitignore", "dist/out.js", "new.js", "src/a.js"]);
    expect(t.dependencies.files.map((f) => f.path)).toEqual(["node_modules/p/index.js"]);
    expect("files" in t.ignored ? t.ignored.files.map((f) => f.path) : null).toEqual([]);
    expect(t.excluded.find((x) => x.path === ".dll")?.file_count).toBe(1);
    expect(t.excluded.find((x) => x.path === "scratch")?.file_count).toBe(2);
    expect(t.excluded.find((x) => x.path === ".git")!.file_count).toBeGreaterThan(0);
    expect(t.total_files_walked).toBe(4 + 1 + 1 + 2 + t.excluded.find((x) => x.path === ".git")!.file_count);
  });
  it("a plain directory: nothing dropped, .gitignore never consulted", () => {
    const root = tempDir("plain");
    write(root, { "a.js": "a", "node_modules/q/i.js": "q" });
    const t = captureTree(root);
    expect(t.included.count + t.dependencies.count).toBe(2);
  });
  it("the frozen digest covers included files (even ones .gitignore lists) and dependencies, not generated folders", () => {
    const root = fixtureRepo({ "a.js": "a", ".gitignore": "dist/\n" });
    const t0 = captureTree(root);
    write(root, { "obj/x.dll": "x" });
    expect(captureTree(root).frozen_digest).toBe(t0.frozen_digest);
    write(root, { "dist/x.js": "x" });
    expect(captureTree(root).frozen_digest).not.toBe(t0.frozen_digest);
    write(root, { "node_modules/p/i.js": "p" });
    expect(captureTree(root).frozen_digest).not.toBe(t0.frozen_digest);
  });
});

describe("submission report (D10)", () => {
  it("reports only excluded CDAS-owned storage, not ordinary excluded image assets", () => {
    const root = fixtureRepo({ "src/a.js": "a\n", "assets/logo.png": "original image bytes" });
    const scratch = join(root, ".cdas-scratch");
    mkdirSync(join(scratch, "run"), { recursive: true });
    writeFileSync(join(scratch, "run", "preview.png"), "CDAS-generated image bytes");

    const { report, submission } = store().submit({ root, cdasOwned: [scratch] });

    expect(submission.tree.excluded).toContainEqual(expect.objectContaining({ path: ".png", file_count: 1 }));
    expect(report.alerts.some((alert) => alert.includes("CDAS_OWNED_INSIDE_TREE") && alert.includes(".png"))).toBe(false);
    expect(submission.tree.excluded).toContainEqual(expect.objectContaining({ path: ".cdas-scratch", reason: "CDAS-owned storage/scratch inside the tree", file_count: 1 }));
    expect(report.alerts).toContain("CDAS_OWNED_INSIDE_TREE: '.cdas-scratch' (1 files) is CDAS storage/scratch inside the reviewed tree; excluded from the capture");
  });

  it("a: staged, unstaged, untracked, deleted and renamed changes vs local HEAD", () => {
    const root = fixtureRepo({ "a.js": "a\n", "b.js": "b\n", "c.js": "c content long enough to rename\n", "d.js": "d\n" });
    write(root, { "a.js": "a2\n", "u.js": "u\n" });
    write(root, { "b.js": "b2\n" });
    git(root, "add", "b.js");
    git(root, "mv", "c.js", "c2.js");
    rmSync(join(root, "d.js"));
    const { report } = store().submit({ root });
    const hc = report.head_comparison;
    if (hc.status !== "PERFORMED") throw new Error(hc.reason);
    expect(hc.staged.map((x) => `${x.status[0]}:${x.path}`).sort()).toEqual(["M:b.js", "R:c2.js"]);
    expect(hc.unstaged.map((x) => `${x.status[0]}:${x.path}`).sort()).toEqual(["D:d.js", "M:a.js"]);
    expect(hc.untracked).toEqual(["u.js"]);
    expect(hc.deleted).toEqual([{ path: "d.js", where: "unstaged" }]);
    expect(hc.renamed).toEqual([{ from: "c.js", to: "c2.js", where: "staged" }]);
    expect(report.notice).toMatch(/not proof of human presence/);
  });
  it("b: no upstream is NOT_PERFORMED; a clone's tracking ref is reported as local, never live, with ahead/behind", () => {
    const origin = fixtureRepo({ "a.js": "a\n" });
    expect(store().submit({ root: origin }).report.remote_tracking).toMatchObject({ status: "NOT_PERFORMED", reason: expect.stringMatching(/^NO_UPSTREAM/) });
    const clone = join(tempDir("clone"), "c");
    git(origin, "clone", "-q", origin, clone);
    write(clone, { "b.js": "b\n" });
    git(clone, "add", "-A");
    git(clone, "commit", "-q", "-m", "local");
    const { report } = store().submit({ root: clone });
    const rt = report.remote_tracking;
    if (rt.status !== "PERFORMED") throw new Error(rt.reason);
    expect(rt).toMatchObject({ ref: "origin/main", ahead: 1, behind: 0 });
    expect(rt.warning).toMatch(/^REMOTE_TRACKING_IS_LOCAL: .*CDAS did not fetch and this is not the live remote$/);
    expect(report.alerts).toContain(rt.warning);
  });
  it("submits and admits the supplied tree even with a stale legacy inception ID", () => {
    const root = fixtureRepo({ "a.js": "a" });
    const s = store();
    mkdirSync(join(s.dir, "snapshots"));
    writeFileSync(join(s.dir, "snapshots", "I-000001.json"), "unreadable legacy evidence");
    const { report, submission, report_digest } = s.submit({ root, snapshot_id: "I-000001" });
    expect(report).not.toHaveProperty("inception_comparison");
    s.acknowledge(submission.submission_id, report_digest);
    expect(() => s.admitDispatch(submission.submission_id, root)).not.toThrow();
    write(root, { "a.js": "changed" });
    expect(code(() => s.admitDispatch(submission.submission_id, root))).toBe("SUBMISSION_CHANGED");
  });
  it("lists content duplicates without dropping either file", () => {
    const { report } = store().submit({ root: fixtureRepo({ "a.js": "same", "b.js": "same", "c.js": "other" }) });
    expect(report.duplicates).toEqual([{ path: "b.js", duplicate_of: "a.js", sha256: h("same") }]);
  });
  it("refuses a store inside the reviewed tree", () => {
    const root = fixtureRepo({ "a.js": "a" });
    const inside = new IntakeStore(join(root, "cdas-store"), fixedClock(T));
    expect(code(() => inside.submit({ root }))).toBe("STORE_INSIDE_REVIEWED_TREE");
  });
});

describe("acknowledgment and freeze (D12, D13)", () => {
  it("dispatch refuses until acknowledged with the exact digest; then admits the unchanged tree", () => {
    const s = store();
    const root = fixtureRepo({ "a.js": "a" });
    const { submission, report_digest } = s.submit({ root });
    const id = submission.submission_id;
    expect(code(() => s.admitDispatch(id, root))).toBe("NOT_ACKNOWLEDGED");
    expect(code(() => s.acknowledge(id, "0".repeat(64)))).toBe("DIGEST_MISMATCH");
    const ack = s.acknowledge(id, report_digest);
    expect(ack).toMatchObject({ kind: "UNSIGNED_INTAKE_ACKNOWLEDGMENT", report_digest });
    expect(ack.notice).toMatch(/not a gate decision/);
    expect(code(() => s.acknowledge(id, report_digest))).toBe("ALREADY_ACKNOWLEDGED");
    expect(s.admitDispatch(id, root).tree.frozen_digest).toBe(submission.tree.frozen_digest);
    expect(code(() => s.admitDispatch(id, tempDir("other")))).toBe("ROOT_MISMATCH");
    expect(code(() => s.admitDispatch("S-000009", root))).toBe("UNKNOWN_SUBMISSION");
    const kinds = s.auditEntries().map((e) => e.kind);
    expect(kinds).toContain("INTAKE_DISPATCH_ADMITTED");
    expect(kinds.filter((k) => k === "REJECTED").length).toBe(5);
  });
  it("a change after acknowledgment invalidates the submission permanently, even if reverted", () => {
    const s = store();
    const root = fixtureRepo({ "a.js": "a" });
    const { submission, report_digest } = s.submit({ root });
    const id = submission.submission_id;
    s.acknowledge(id, report_digest);
    mkdirSync(join(root, "node_modules", "p"), { recursive: true });
    writeFileSync(join(root, "node_modules", "p", "i.js"), "tampered");
    expect(code(() => s.admitDispatch(id, root))).toBe("SUBMISSION_CHANGED");
    expect(s.invalidation(id)?.changed).toEqual(["node_modules/p/i.js"]);
    rmSync(join(root, "node_modules"), { recursive: true });
    expect(code(() => s.admitDispatch(id, root))).toBe("SUBMISSION_INVALIDATED");
    const next = s.submit({ root });
    expect(next.submission.submission_id).toBe("S-000002");
  });
  it("files the sandbox writes into a CDAS-owned folder inside the tree after acknowledgment do not invalidate the submission", () => {
    const s = store();
    const root = fixtureRepo({ "a.js": "a" });
    const scratch = join(root, "temp", "sandbox");
    mkdirSync(join(scratch, "old-run"), { recursive: true });
    writeFileSync(join(scratch, "old-run", "x.txt"), "before");
    const { submission, report_digest } = s.submit({ root, cdasOwned: [scratch] });
    const id = submission.submission_id;
    s.acknowledge(id, report_digest);
    // a run writes its own working folder into the scratch area, as the adversary tools do
    mkdirSync(join(scratch, "adversary-1-abc"), { recursive: true });
    writeFileSync(join(scratch, "adversary-1-abc", "y.txt"), "during");
    expect(s.admitDispatch(id, root).tree.frozen_digest).toBe(submission.tree.frozen_digest);
    // a change to a reviewed file is still caught
    writeFileSync(join(root, "a.js"), "changed");
    expect(code(() => s.admitDispatch(id, root))).toBe("SUBMISSION_CHANGED");
    expect(s.invalidation(id)?.changed).toEqual(["a.js"]);
  });
  it("a report edited on disk no longer matches its acknowledgment", () => {
    const s = store();
    const root = fixtureRepo({ "a.js": "a" });
    const { submission, report_digest } = s.submit({ root });
    s.acknowledge(submission.submission_id, report_digest);
    const p = join(s.dir, "submissions", submission.submission_id, "report.json");
    writeFileSync(p, readFileSync(p, "utf8").replace('"duplicates":[]', '"duplicates":[{"duplicate_of":"x","path":"y","sha256":"' + h("q") + '"}]'));
    expect(code(() => s.admitDispatch(submission.submission_id, root))).toBe("DIGEST_MISMATCH");
  });

  it("produces identical submission_digest and report_digest across different clock times (D5: timestamps omitted from digest)", () => {
    const s1 = new IntakeStore(tempDir("intake-store-1"), fixedClock("2026-10-14T00:00:00.000Z"));
    const s2 = new IntakeStore(tempDir("intake-store-2"), fixedClock("2026-10-26T18:00:00.000Z"));
    const root = fixtureRepo({ "a.js": "a\n" });

    const r1 = s1.submit({ root });
    const r2 = s2.submit({ root });

    expect(r1.submission.captured_at).not.toBe(r2.submission.captured_at);
    expect(r1.report.generated_at).not.toBe(r2.report.generated_at);
    expect(r1.report.submission_digest).toBe(r2.report.submission_digest);
    expect(r1.report_digest).toBe(r2.report_digest);
  });

  it("submitting a repo with core.fsmonitor records GIT_SKIPPED alert and repo.vcs is none (A5)", () => {
    const s = store();
    const root = fixtureRepo({ "a.js": "a\n" });
    const configPath = join(root, ".git", "config");
    writeFileSync(configPath, `${readFileSync(configPath, "utf8")}[core]\n\tfsmonitor = node -e "process.exit(1)"\n`);
    const { submission, report } = s.submit({ root });
    expect(submission.repo.vcs).toBe("none");
    expect(report.alerts.some((a) => a.startsWith("GIT_SKIPPED:"))).toBe(true);
  });
});
