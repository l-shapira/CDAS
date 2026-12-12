import { describe, expect, it } from "vitest";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { fixedClock } from "@cdas/core";
import {
  AuditLog, readAudit, AuditIntegrityError, writeVerified, readVerified, ArtifactVerificationError,
  checkAccess, matchesGlob, computeBinding, evaluateFreshness, snapshotDeps, type ScopeSpec,
} from "../src/index.js";
import { fixtureRepo, git, tempDir, write } from "./helpers.js";

const scope: ScopeSpec = { allow: ["src/", "tests/**/*.cs", "README.md"], deny: ["src/secrets/**"], tools: ["read", "grep"] };
const components = { rule_set: "rs1", policy: "p1", context: "c1", config: "cfg1" };
const bind = (root: string) => computeBinding({ root, scope, components, tools: [{ name: "node", version: "24" }], env: { os: "test" } });

describe("glob + scope enforcement (doc §6)", () => {
  it("glob semantics", () => {
    expect(matchesGlob("src/a/b.cs", "src/")).toBe(true);
    expect(matchesGlob("src/a.cs", "src/*.cs")).toBe(true);
    expect(matchesGlob("src/a/b.cs", "src/*.cs")).toBe(false);
    expect(matchesGlob("a.cs", "**/*.cs")).toBe(true);
    expect(matchesGlob("x/y/a.cs", "**/*.cs")).toBe(true);
    expect(matchesGlob("srcX/a", "src/")).toBe(false);
  });
  it("deny wins, default deny, root escape, tool allowlist", () => {
    const root = tempDir("scope");
    expect(checkAccess(root, scope, "src/app.cs", "read").decision).toBe("ALLOW");
    expect(checkAccess(root, scope, "src/secrets/k.txt", "read")).toMatchObject({ decision: "DENY", rule: "deny:src/secrets/**" });
    expect(checkAccess(root, scope, "docs/x.md", "read")).toMatchObject({ decision: "DENY", rule: "default" });
    expect(checkAccess(root, scope, "../outside.cs", "read")).toMatchObject({ decision: "DENY", rule: "root" });
    expect(checkAccess(root, scope, join(root, "..", "x", "src", "a.cs"), "read")).toMatchObject({ decision: "DENY", rule: "root" });
    expect(checkAccess(root, scope, "src/app.cs", "shell")).toMatchObject({ decision: "DENY", rule: "tools" });
  });
});

describe("write → parse → validate → cross-check (doc §48.18)", () => {
  const S = z.object({ a: z.number(), b: z.string() });
  it("verifies, refuses invalid, detects tamper and non-canonical form, enforces immutability", () => {
    const d = tempDir("art");
    const p = join(d, "x.json");
    expect(writeVerified(p, { b: "x", a: 1 }, S).verified).toBe(true);
    expect(readFileSync(p, "utf8")).toBe('{"a":1,"b":"x"}\n');
    expect(() => writeVerified(join(d, "bad.json"), { a: "no" } as never, S)).toThrow(ArtifactVerificationError);
    expect(() => writeVerified(join(d, "cc.json"), { a: 1, b: "x" }, S, { crossCheck: () => "source disagrees" })).toThrow(/cross-check/);
    writeFileSync(p, '{"b":"x","a":1}\n');
    expect(() => readVerified(p, S)).toThrow(/canonical/);
    writeFileSync(p, '{"a":1,"b":"x","extra":1}\n');
    expect(() => readVerified(p, S)).toThrow(/canonical/);
    const imm = join(d, "imm.json");
    writeVerified(imm, { a: 1, b: "x" }, S, { immutable: true });
    expect(() => writeVerified(imm, { a: 2, b: "y" }, S, { immutable: true })).toThrow(/EEXIST/);
  });
});

describe("hash-chained audit log", () => {
  it("chains entries and detects tampering / truncation", () => {
    const p = join(tempDir("audit"), "a.jsonl");
    const log = new AuditLog(p, fixedClock("2026-01-01T00:00:00.000Z"));
    log.append("RUN_CREATED", { x: 1 });
    log.append("SCOPE_DECISION", { y: 2 });
    expect(readAudit(p).map((e) => e.seq)).toEqual([0, 1]);
    const original = readFileSync(p, "utf8");
    writeFileSync(p, original.replace('"x":1', '"x":9'));
    expect(() => readAudit(p)).toThrow(AuditIntegrityError);
    writeFileSync(p, original);
    appendFileSync(p, '{"partial":');
    expect(() => readAudit(p)).toThrow(/truncated/);
  });
});

describe("source binding (doc §5, §48.1)", () => {
  it("binds git trees + in-scope file hashes; deterministic; detects dirty edits", () => {
    const files = { "src/a.cs": "class A {}", "src/secrets/k.txt": "k", "docs/x.md": "d", "README.md": "r" };
    const r1 = fixtureRepo(files), r2 = fixtureRepo(files);
    const b1 = bind(r1), b2 = bind(r2);
    expect(b1.repo.vcs).toBe("git");
    expect(b1.files.map((f) => f.path)).toEqual(["README.md", "src/a.cs"]);
    expect(b1.head?.tree).toBe(git(r1, "rev-parse", "HEAD^{tree}").trim());
    expect([b1.dirty, b1.changed_files]).toEqual([false, []]);
    expect(b2.subject_hash).toBe(b1.subject_hash); // same content + fixed commit dates
    write(r1, { "src/a.cs": "class A { int x; }", "src/new.cs": "class N {}" });
    const b3 = bind(r1);
    expect(b3.dirty).toBe(true);
    expect(b3.changed_files).toEqual(["src/a.cs", "src/new.cs"]);
    expect(b3.subject_hash).not.toBe(b1.subject_hash);
  });
  it("works on non-git directories via file manifest", () => {
    const root = tempDir("plain");
    write(root, { "src/a.cs": "x", "other.txt": "y" });
    const b = bind(root);
    expect([b.repo.vcs, b.head, b.files.map((f) => f.path)]).toEqual(["none", null, ["src/a.cs"]]);
  });
});

describe("freshness (doc §48.14)", () => {
  it("VALID → PARTIALLY_STALE → STALE with upstream propagation", () => {
    const root = fixtureRepo({ "src/a.cs": "a", "src/b.cs": "b" });
    const b0 = bind(root);
    const items = [
      { id: "rule-a", deps: snapshotDeps(b0, ["file:src/a.cs", "component:rule_set"]) },
      { id: "rule-b", deps: snapshotDeps(b0, ["file:src/b.cs"]) },
      { id: "derived", deps: {}, depends_on: ["rule-a"] },
    ];
    expect(evaluateFreshness(items, b0).status).toBe("VALID");
    write(root, { "src/a.cs": "a2" });
    const r = evaluateFreshness(items, bind(root));
    expect(r.status).toBe("PARTIALLY_STALE");
    expect(r.stale).toEqual(["derived", "rule-a"]);
    expect(r.items.find((i) => i.id === "derived")!.reasons).toEqual(["upstream rule-a stale"]);
    write(root, { "src/b.cs": "b2" });
    const changedRules = computeBinding({ root, scope, components: { ...components, rule_set: "rs2" }, tools: [], env: {} });
    expect(evaluateFreshness(items, changedRules).status).toBe("STALE");
    expect(evaluateFreshness([], b0).status).toBe("STALE");
    expect(() => snapshotDeps(b0, ["file:nope.cs"])).toThrow(/unknown dependency/);
  });
});
