import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { existsSync, writeFileSync, mkdirSync, rmSync, openSync, writeSync, closeSync } from "node:fs";
import { join } from "node:path";
import { fixedClock, resolveLimits, sha256Hex, LimitExceededError, type Limits } from "@cdas/core";
import { RunStore, computeBinding, readAudit, DECISION_SCHEMA, type ScopeSpec } from "../src/index.js";
import { fixtureRepo, tempDir, write } from "./helpers.js";

const T = "2026-01-01T00:00:00.000Z";
const scope: ScopeSpec = { allow: ["src/"], deny: [], tools: ["read"] };
const bind = (root: string, limits?: Limits) => computeBinding({
  root, scope, components: { rule_set: "rs", policy: "p", context: "c", config: "cfg" }, tools: [], env: {},
  ...(limits ? { limits } : {}),
});
const alert = (f: () => unknown): LimitExceededError => {
  try { f(); } catch (e) { if (e instanceof LimitExceededError) return e; throw e; }
  throw new Error("expected LIMIT_EXCEEDED, nothing was raised");
};
const rejectedCodes = (storeDir: string, id: string) =>
  readAudit(join(storeDir, "runs", id, "audit.jsonl")).filter((e) => e.kind === "REJECTED").map((e) => (e.data as { code: string }).code);

describe("limits in the control plane", () => {
  it("binding: oversized file is hashed without throwing and too many files truncates with files_over_limit", () => {
    const repo = fixtureRepo({ "src/a.cs": "0123456789", "src/b.cs": "b" });
    const b1 = bind(repo, resolveLimits({ maxFileBytes: 5 }));
    expect(b1.files.length).toBe(2);
    const b2 = bind(repo, resolveLimits({ maxFiles: 1 }));
    expect(b2.files.length).toBe(1);
    expect(b2.env.files_over_limit).toMatch(/2 candidate files; first 1 bound/);
    expect(bind(repo).limits.maxFileBytes).toBeGreaterThan(5); // limits are recorded in the binding
  });

  it("hashes a file larger than maxFileBytes (70 MiB) without throwing (B3.1)", () => {
    const root = tempDir("bigfile");
    const p = join(root, "src", "large.cs");
    mkdirSync(join(root, "src"), { recursive: true });
    const chunkSize = 1024 * 1024;
    const chunk = Buffer.alloc(chunkSize, "x");
    const hasher = createHash("sha256");
    const fd = openSync(p, "w");
    for (let i = 0; i < 70; i++) {
      writeSync(fd, chunk);
      hasher.update(chunk);
    }
    closeSync(fd);
    const expectedSha256 = hasher.digest("hex");
    try {
      const b = bind(root, resolveLimits({ maxFileBytes: 64 * 1024 * 1024 }));
      expect(b.files.length).toBe(1);
      expect(b.files[0]!.path).toBe("src/large.cs");
      expect(b.files[0]!.sha256).toBe(expectedSha256);
    } finally {
      rmSync(p, { force: true });
    }
  });

  it("computeBinding over workspace with 5 files truncates to maxFiles 3 (B3.2)", () => {
    const root = tempDir("fivefiles");
    write(root, {
      "src/1.cs": "1", "src/2.cs": "2", "src/3.cs": "3", "src/4.cs": "4", "src/5.cs": "5",
    });
    const b = bind(root, resolveLimits({ maxFiles: 3 }));
    expect(b.files.length).toBe(3);
    expect(b.env.files_over_limit).toMatch(/5 candidate files; first 3 bound/);
  });

  it("store: limit mismatch, iteration ceiling, run count", () => {
    const repo = fixtureRepo({ "src/a.cs": "a" });
    const store = new RunStore(tempDir("store"), fixedClock(T), { maxRuns: 1 });
    expect(() => store.createRun({ binding: bind(repo), reviewRoot: repo, mode: "SOURCE_ONLY" })).toThrow(/different limits/);
    const b = bind(repo, store.limits);
    expect(alert(() => store.createRun({ binding: b, reviewRoot: repo, mode: "SOURCE_ONLY", maxIterations: 11 })).limit).toBe("maxIterations");
    store.createRun({ binding: b, reviewRoot: repo, mode: "SOURCE_ONLY" });
    expect(alert(() => store.createRun({ binding: b, reviewRoot: repo, mode: "SOURCE_ONLY" })).limit).toBe("maxRuns");
  });

  it("completePhase/decide/checkAccess breaches are rejected AND audited", () => {
    const repo = fixtureRepo({ "src/a.cs": "a" });
    const storeDir = tempDir("store");
    const store = new RunStore(storeDir, fixedClock(T), { maxOpenFindings: 5, maxStringLength: 100, maxEvidenceFileBytes: 4 });
    const b = bind(repo, store.limits);
    const { run_id: id } = store.createRun({ binding: b, reviewRoot: repo, mode: "SOURCE_ONLY" });
    const base = { phase: "DISCOVER" as const, iteration: 1, status: "COMPLETED" as const, open_findings: 0, reason: "ok", started: T, evidence: [], current: b };
    expect(alert(() => store.completePhase(id, { ...base, open_findings: 6 })).limit).toBe("maxOpenFindings");
    expect(alert(() => store.completePhase(id, { ...base, reason: "x".repeat(101) })).limit).toBe("maxStringLength");
    writeFileSync(join(store.evidenceDir(id), "big.txt"), "12345");
    expect(alert(() => store.completePhase(id, { ...base, evidence: [{ path: "big.txt", sha256: sha256Hex("12345"), deps: {} }] })).limit)
      .toBe("maxEvidenceFileBytes");
    expect(alert(() => store.checkAccess(id, "src/" + "a".repeat(5000), "read")).limit).toBe("maxPathLength");
    expect(() => store.decide(id, {
      schema: DECISION_SCHEMA, review_id: id, subject_hash: b.subject_hash, findings_considered: [],
      policy_hash: "p", time: T, identity: "x", decision: "APPROVE", reason: "y".repeat(101),
    })).toThrow(/^HUMAN_AUTHORIZATION_NOT_IMPLEMENTED/); // refused before its (oversized) content is read
    expect(rejectedCodes(storeDir, id)).toEqual([...Array(4).fill("LIMIT_EXCEEDED"), "HUMAN_AUTHORIZATION_NOT_IMPLEMENTED"]);
    expect(store.state(id).phase).toBe("DISCOVER"); // nothing advanced
  });

  it("a full audit log fails loudly with both errors, never swallowing the refusal", () => {
    const repo = fixtureRepo({ "src/a.cs": "a" });
    const store = new RunStore(tempDir("store"), fixedClock(T), { maxAuditEntries: 1 });
    const b = bind(repo, store.limits);
    const { run_id: id } = store.createRun({ binding: b, reviewRoot: repo, mode: "SOURCE_ONLY" });
    const phase = { phase: "DISCOVER" as const, iteration: 1, status: "COMPLETED" as const, open_findings: 0, reason: "ok", started: T, evidence: [] };
    const names = (f: () => unknown): string[] => {
      try { f(); } catch (e) { return e instanceof AggregateError ? e.errors.map((x: Error) => x.name) : [(e as Error).name]; }
      return [];
    };
    // Legal phase but no audit room: refused before the immutable receipt is written, and the refusal cannot be audited either.
    expect(names(() => store.completePhase(id, { ...phase, current: b }))).toEqual(["LimitExceededError", "LimitExceededError"]);
    expect(existsSync(join(store.root, "runs", id, "receipts"))).toBe(false);
    // A stale-subject refusal with a full log surfaces both the refusal and the audit failure.
    write(repo, { "src/a.cs": "changed" });
    expect(names(() => store.completePhase(id, { ...phase, current: bind(repo, store.limits) })))
      .toEqual(["LimitExceededError", "LimitExceededError"]);
  });
});
