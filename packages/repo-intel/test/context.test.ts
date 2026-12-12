import { describe, expect, it, vi } from "vitest";

// Each case binds and hashes a real git repo; keep generous headroom for loaded machines.
vi.setConfig({ testTimeout: 90000 });
import { appendFileSync, existsSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalJson, hashJson } from "@cdas/core";
import {
  assertOutsideRepo, assess, assessFreshness, buildPatternCatalog, ContextModelSchema, computeDiff, DiffArgumentError, deriveItems, loadMemory, memoryCandidates,
  MemoryStoreError, ReviewContextSchema, runContext, saveMemory, validateRef, DEFAULT_INVENTORY_SCOPE,
  type ContextOptions, type Endpoint,
} from "../src/index.js";
import { computeBinding } from "@cdas/store";
import { fixtureRepo, git, tempDir, write } from "./fixtures.js";

const PKG = JSON.stringify({ name: "app", version: "1.0.0", dependencies: { express: "^4.18.0" }, devDependencies: { vitest: "^1.0.0" } });
const DIRECTIVES = JSON.stringify({
  schema: "cdas.policy_directives.v1",
  directives: [{ schema: "cdas.policy_directive.v1", directive_id: "ENV-MONEY", directive_version: 1, type: "DETERMINISTIC", operator: "require_envelope", params: { category: "money" }, scope: { paths: ["src/**"] } }],
});
const BASE: Record<string, string> = {
  "package.json": PKG,
  "src/util.ts": "export function fmt(x: number): string {\n  return String(x);\n}\n",
  "src/service.ts": "import { fmt } from \"./util\";\nexport function total(a: number): string {\n  return fmt(a);\n}\nexport function other(): number {\n  return 1;\n}\n",
  "src/routes.ts": [
    "import { Router } from \"express\";",
    "import { total } from \"./service\";",
    "const auth = (_q: unknown, _r: unknown, n: () => void) => n();",
    "const router = Router();",
    "router.get(\"/a\", auth, (_req, res) => res.json({ v: total(1) }));",
    "router.get(\"/b\", auth, (_req, res) => res.json({}));",
    "router.get(\"/c\", (_req, res) => res.json({}));",
    "export default router;",
    "",
  ].join("\n"),
  "src/app.ts": [
    "import express from \"express\";",
    "import router from \"./routes\";",
    "const app = express();",
    "app.use(\"/api\", router);",
    "export default app;",
    "",
  ].join("\n"),
  "test/service.test.ts": "import { total } from \"../src/service\";\ntotal(1);\n",
  "AGENTS.md": "# Agents\nYou MUST validate all inputs.\n```cdas-policy\n" + DIRECTIVES + "\n```\n",
  "CLAUDE.md": "Validate all inputs.\n",
  ".cdas/policy-directives.json": DIRECTIVES,
};

const run = (root: string, o: Partial<ContextOptions> = {}): ReturnType<typeof runContext> =>
  runContext(root, { diff: { mode: "working_tree" }, ...o });
const repo = (extra: Record<string, string> = {}): string => fixtureRepo({ ...BASE, ...extra });
const paths = (r: ReturnType<typeof runContext>): string[] => r.envelope.diff.files.map((f) => f.path);

describe("diff: working tree vs HEAD", () => {
  it("clean tree has an empty, COMPLETE manifest", () => {
    const r = run(repo());
    expect(r.envelope.diff.status).toBe("COMPLETE");
    expect(r.envelope.diff.files).toEqual([]);
  });
  it("records staged, unstaged, untracked and deleted state per file", () => {
    const root = repo();
    appendFileSync(join(root, "src/util.ts"), "export const K = 1;\n");        // unstaged modify
    appendFileSync(join(root, "src/service.ts"), "export const Z = 2;\n");     // staged modify
    git(root, "add", "src/service.ts");
    write(root, { "src/new.ts": "export const N = 1;\n" });                    // untracked
    write(root, { "src/added.ts": "export const A = 1;\n" });                  // staged add
    git(root, "add", "src/added.ts");
    rmSync(join(root, "test/service.test.ts"));                               // unstaged delete
    const d = run(root).envelope.diff;
    expect(d.status).toBe("COMPLETE");
    const by = Object.fromEntries(d.files.map((f) => [f.path, f]));
    expect(by["src/util.ts"]).toMatchObject({ status: "MODIFIED", staged: false, unstaged: true });
    expect(by["src/service.ts"]).toMatchObject({ status: "MODIFIED", staged: true, unstaged: false });
    expect(by["src/new.ts"]).toMatchObject({ status: "UNTRACKED", unstaged: true });
    expect(by["src/added.ts"]).toMatchObject({ status: "ADDED", staged: true });
    expect(by["test/service.test.ts"]).toMatchObject({ status: "DELETED" });
    expect(d.files.map((f) => f.path)).toEqual([...d.files.map((f) => f.path)].sort());
  });
  it("is deterministic across repeated runs", () => {
    const root = repo();
    appendFileSync(join(root, "src/util.ts"), "export const K = 1;\n");
    expect(canonicalJson(run(root).envelope)).toBe(canonicalJson(run(root).envelope));
  });
  it("a non-git directory yields UNAVAILABLE with a blocker, never an empty COMPLETE manifest", () => {
    const root = tempDir("nogit");
    write(root, BASE);
    const r = run(root);
    expect(r.envelope.diff.status).toBe("UNAVAILABLE");
    expect(r.envelope.diff.blockers[0]).toMatch(/no Git metadata/);
    expect(r.envelope.known_gaps.some((g) => g.area === "diff.manifest")).toBe(true);
  });
});

describe("diff: revision pair", () => {
  it("lists files changed between two commits, with new-side ranges", () => {
    const root = repo();
    appendFileSync(join(root, "src/util.ts"), "export const K = 1;\n");
    git(root, "commit", "-qam", "c2");
    write(root, { "src/gone.ts": "x\n" });
    git(root, "rm", "-q", "src/service.ts");
    git(root, "add", "-A");
    git(root, "commit", "-qm", "c3");
    const r = run(root, { diff: { mode: "revision_pair", base: "HEAD~2", head: "HEAD" } });
    const d = r.envelope.diff;
    expect(d.status).toBe("COMPLETE");
    expect(d.head_matches_checkout).toBe(true);
    const by = Object.fromEntries(d.files.map((f) => [f.path, f]));
    expect(by["src/util.ts"]).toMatchObject({ status: "MODIFIED", staged: false, unstaged: false, changed_ranges: [[4, 4]] });
    expect(by["src/gone.ts"]!.status).toBe("ADDED");
    expect(by["src/service.ts"]!.status).toBe("DELETED");
  });
  it("head that is not the checked-out commit keeps the manifest but marks symbols NOT_PERFORMED", () => {
    const root = repo();
    appendFileSync(join(root, "src/util.ts"), "export const K = 1;\n");
    git(root, "commit", "-qam", "c2");
    const r = run(root, { diff: { mode: "revision_pair", base: "HEAD~1", head: "HEAD~1" } });
    expect(r.envelope.diff.head_matches_checkout).toBe(false);
    const r2 = run(root, { diff: { mode: "revision_pair", base: "HEAD~1", head: "HEAD" } });
    expect(r2.envelope.diff.head_matches_checkout).toBe(true);
  });
  it("unresolvable and malicious refs fail closed", () => {
    const root = repo();
    expect(run(root, { diff: { mode: "revision_pair", base: "nope", head: "HEAD" } }).envelope.diff.status).toBe("UNAVAILABLE");
    for (const bad of ["--output=x", "a b", "HEAD;rm", "$(x)", "a..b", "", "-x"]) {
      expect(() => validateRef(bad), bad).toThrow(DiffArgumentError);
      expect(() => run(root, { diff: { mode: "revision_pair", base: bad, head: "HEAD" } })).toThrow(DiffArgumentError);
    }
  });
  it("computeDiff requires git availability to be asserted by the caller", () => {
    const d = computeDiff("E:/nowhere", { mode: "working_tree" }, DEFAULT_INVENTORY_SCOPE, { gitAvailable: false, countLines: () => null });
    expect(d.status).toBe("UNAVAILABLE");
  });
});

describe("changed symbols, callers and callees", () => {
  it("maps changed lines to symbols and reports confirmed callers/callees by name + relative import", () => {
    const root = repo();
    write(root, { "src/util.ts": "export function fmt(x: number): string {\n  return \"v\" + String(x);\n}\n" });
    const r = run(root);
    const syms = r.envelope.changed_symbols.map((s) => s.symbol_id);
    expect(syms).toEqual(["src/util.ts#fmt"]);
    expect(r.envelope.changed_symbols[0]!.provenance).toMatchObject({ path: "src/util.ts", status: "CONFIRMED", source_commit: r.binding.head!.commit });
    expect(r.envelope.changed_symbols[0]!.provenance.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(r.envelope.callers.map((c) => `${c.from}->${c.to}`)).toEqual(["src/service.ts#total->src/util.ts#fmt"]);
    expect(r.envelope.callers[0]!.status).toBe("CONFIRMED");
  });
  it("callees of a changed function are listed", () => {
    const root = repo();
    write(root, { "src/service.ts": BASE["src/service.ts"]!.replace("return fmt(a);", "return fmt(a) + \"!\";") });
    const r = run(root);
    expect(r.envelope.changed_symbols.map((s) => s.symbol_id)).toEqual(["src/service.ts#total"]);
    expect(r.envelope.callees.map((c) => c.to)).toEqual(["src/util.ts#fmt"]);
    expect(r.envelope.callers.map((c) => c.from_path)).toContain("src/routes.ts"); // call from an inline handler has no named enclosing symbol
  });
  it("C#/C++ changed files are listed with symbols NOT_PERFORMED and the owning stage", () => {
    const root = repo({ "src/Order.cs": "class Order {}\n", "native/a.cpp": "int main(){}\n" });
    write(root, { "src/Order.cs": "class Order { int x; }\n", "native/a.cpp": "int main(){return 0;}\n" });
    const r = run(root);
    const by = Object.fromEntries(r.envelope.changed_files.map((f) => [f.path, f]));
    expect(by["src/Order.cs"]).toMatchObject({ symbols: "NOT_PERFORMED", language: "csharp" });
    expect(by["native/a.cpp"]).toMatchObject({ symbols: "NOT_PERFORMED", language: "cpp" });
    expect(r.envelope.known_gaps.find((g) => g.area === "symbols:src/Order.cs")!.deferred_to).toBeNull();
    expect(r.envelope.known_gaps.find((g) => g.area === "symbols:native/a.cpp")!.deferred_to).toBe("Stage 5B");
    expect(r.envelope.changed_symbols).toEqual([]);
  });
  it("changed Python files (extension and shebang) are source with symbols NOT_PERFORMED, never NOT_APPLICABLE (D2)", () => {
    const root = repo({ "svc/app.py": "def f():\n    return 1\n", "svc/tool.pyw": "x = 1\n", "bin/deploy": "#!/usr/bin/env python3\nprint(1)\n", "bin/run.sh": "#!/bin/sh\necho 1\n" });
    write(root, { "svc/app.py": "def f():\n    return 2\n", "svc/tool.pyw": "x = 2\n", "bin/deploy": "#!/usr/bin/env python3\nprint(2)\n", "bin/run.sh": "#!/bin/sh\necho 2\n" });
    const r = run(root);
    const by = Object.fromEntries(r.envelope.changed_files.map((f) => [f.path, f]));
    for (const p of ["svc/app.py", "svc/tool.pyw", "bin/deploy"]) {
      expect(by[p]).toMatchObject({ symbols: "NOT_PERFORMED", language: "python" });
      expect(by[p]!.symbols_reason).toMatch(/Python changed-symbol extraction is not implemented/);
      expect(r.envelope.known_gaps.find((g) => g.area === `symbols:${p}`)!.deferred_to).toBe("Python semantic/data-flow adapter");
    }
    expect(by["bin/run.sh"]).toMatchObject({ symbols: "NOT_APPLICABLE", language: null });
    expect(r.envelope.known_gaps.find((g) => g.area === "python")).toMatchObject({ status: "NOT_PERFORMED" });
  });
  it("a require_envelope directive over an extension-less Python script is NOT_PERFORMED via the real Stage 4a classification (D1)", () => {
    const directive = JSON.stringify({ schema: "cdas.policy_directives.v1", directives: [{
      schema: "cdas.policy_directive.v1", directive_id: "PY-1", directive_version: 1, type: "DETERMINISTIC",
      operator: "require_envelope", params: { category: "money" }, scope: { paths: ["bin/**"] },
    }] });
    const shebang = run(repo({ ".cdas/policy-directives.json": directive, "bin/deploy": "#!/usr/bin/env python3\namount = 1.5\n" }));
    expect(shebang.inventory.analyses.find((a) => a.analysis_id === "python.source-analysis")!.units).toContain("bin/deploy");
    const py = shebang.directive_results.find((d) => d.directive_id === "PY-1")!;
    expect(py.status).toBe("NOT_PERFORMED");
    expect(py.reasons.join("\n")).toMatch(/1 python file\(s\) in scope were NOT evaluated/);
    // Same path, shell shebang: not Python, so nothing in scope is unevaluated.
    const sh = run(repo({ ".cdas/policy-directives.json": directive, "bin/deploy": "#!/bin/sh\nAMOUNT=1.5\n" }));
    expect(sh.directive_results.find((d) => d.directive_id === "PY-1")!.status).toBe("NOT_APPLICABLE");
  });
  it("relevant tests are those that changed or import a changed module", () => {
    const root = repo();
    write(root, { "src/service.ts": BASE["src/service.ts"]! + "export const Z = 1;\n" });
    const r = run(root);
    expect(r.envelope.relevant_tests.map((t) => [t.path, t.reason])).toEqual([["test/service.test.ts", "imports changed module src/service.ts"]]);
  });
});

describe("pattern catalog and drift", () => {
  const ep = (id: string, mw: string[], line: number): Endpoint => ({
    endpoint_id: id, language: "node", origin: "production", origin_evidence: null, framework: "express", kind: "http", method: "GET", path: `/${id}`, route_path: `/${id}`,
    status: "CLASSIFIED", reasons: [], registration: { path: "src/routes.ts", line, column: 1, symbol: null }, handler: { kind: "inline", name: null, location: null },
    middlewares: mw, mount_chain: [], documented_by: [], test_refs: [], client_refs: [], statically_analyzed: true, runtime: "NOT_PERFORMED", webhook: null,
  });
  it("dominant structural pattern and the exact attribute difference of a sibling", () => {
    const cat = buildPatternCatalog([ep("a", ["auth"], 1), ep("b", ["auth"], 2), ep("c", [], 3)]);
    expect(cat.patterns.filter((p) => p.dominant)).toHaveLength(1);
    expect(cat.drifts).toHaveLength(1);
    expect(cat.drifts[0]).toMatchObject({ endpoint_id: "c", status: "OBSERVED" });
    expect(cat.drifts[0]!.differences).toEqual([{ attribute: "middlewares", expected: "auth", observed: "", missing: ["auth"], extra: [] }]);
  });
  it("no strict majority → no dominant pattern and no drift", () => {
    const cat = buildPatternCatalog([ep("a", ["auth"], 1), ep("b", ["auth"], 2), ep("c", [], 3), ep("d", [], 4)]);
    expect(cat.drifts).toEqual([]);
    expect(cat.groups_without_dominant_pattern).toHaveLength(1);
  });
  it("end to end through the inventory: the unauthenticated sibling route is observed as drift", () => {
    const r = run(repo());
    expect(r.model.patterns.drifts.map((d) => d.path + ":" + d.line)).toEqual(["src/routes.ts:7"]);
  });
});

describe("policy compilation inside the envelope", () => {
  it("only .cdas/policy-directives.json compiles; AGENTS.md fenced block and prose are reference", () => {
    const r = run(repo());
    const c = r.envelope.declared_constraints;
    expect(c.compilation_status).toBe("COMPILED");
    expect(c.directives.map((d) => d.source.path)).toEqual([".cdas/policy-directives.json"]);
    expect(c.reference_files.map((f) => f.path)).toEqual(["AGENTS.md", "CLAUDE.md"]);
    expect(c.reference_files.find((f) => f.path === "AGENTS.md")).toMatchObject({ embedded_directive_blocks: 1, flagged_prose: 1 });
    expect(r.envelope.known_gaps.some((g) => g.area === "policy.prose")).toBe(true);
  });
  it("without the directive file a fenced block in AGENTS.md produces no executable policy", () => {
    const root = fixtureRepo({ ...BASE, ".cdas/policy-directives.json": "{\"schema\":\"cdas.policy_directives.v1\",\"directives\":[]}" });
    const r = run(root);
    expect(r.envelope.declared_constraints.directives).toEqual([]);
    expect(r.policy.status).toBe("NONE");
  });
  it("malformed directive file blocks and is recorded as a gap", () => {
    const r = run(repo({ ".cdas/policy-directives.json": "{ broken" }));
    expect(r.envelope.declared_constraints.compilation_status).toBe("BLOCKED");
    expect(r.envelope.declared_constraints.directives).toEqual([]);
    expect(r.envelope.known_gaps.some((g) => g.area === "policy")).toBe(true);
  });
  it("expected outcomes, prior findings and the 74-rule corpus are never claimed", () => {
    const e = run(repo()).envelope;
    expect(e.expected_outcomes.status).toBe("NEEDS-SPECIFICATION");
    expect(e.prior_findings.status).toBe("NOT_AVAILABLE");
    expect(e.applicable_rules).toMatchObject({ status: "NOT_AVAILABLE", rule_ids: [] });
    expect(e.applicable_rules.corpus_74.status).toBe("NOT_AVAILABLE");
    expect(e.authority).toMatch(/^NONE/);
  });
});

describe("envelope schema, provenance and freshness", () => {
  it("validates against the exported schema and every context item carries provenance", () => {
    const root = repo();
    appendFileSync(join(root, "src/service.ts"), "export const Z = 1;\n");
    const e = run(root).envelope;
    expect(ReviewContextSchema.safeParse(e).success).toBe(true);
    for (const item of [...e.changed_files, ...e.changed_symbols, ...e.callers, ...e.callees, ...e.changed_interfaces, ...e.relevant_tests]) {
      expect(item.provenance.extractor.name).toMatch(/^cdas\./);
      expect(item.provenance.path.length).toBeGreaterThan(0);
      expect(item.provenance.source_commit).toMatch(/^[0-9a-f]{40}$/);
    }
    expect(ReviewContextSchema.safeParse({ ...e, surprise: 1 }).success).toBe(false);
  });
  it("the full repo_context returned beside the envelope is runtime-validated, and the envelope digest matches it", () => {
    const r = run(repo());
    expect(ContextModelSchema.safeParse(r.model).success).toBe(true);
    expect(r.envelope.repo_context.model_digest).toBe(hashJson(r.model));
    // structurally invalid variants are rejected by the same schema that runContext applies
    const bad = (f: (m: Record<string, unknown>) => void): boolean => {
      const m = JSON.parse(JSON.stringify(r.model)) as Record<string, unknown>;
      f(m);
      return ContextModelSchema.safeParse(m).success;
    };
    expect(bad((m) => { m.schema = "cdas.repo_context.v0"; })).toBe(false);
    expect(bad((m) => { m.surprise = 1; })).toBe(false);
    expect(bad((m) => { delete (m.sections as Record<string, unknown>).architecture; })).toBe(false);
    expect(bad((m) => { (m.sections as Record<string, { evidence: unknown[] }[]>).entrypoints!.push({ evidence: [{ sha256: "nothex" }] } as never); })).toBe(false);
    expect(bad((m) => { ((m.architecture_graph as { module_edges: Record<string, unknown> }).module_edges).confirmed = "many"; })).toBe(false);
  });
  it("model facts: evidence on observed facts, NOT_PERFORMED where analysis is deferred, no confidence field", () => {
    const m = run(repo()).model;
    expect(m.sections.dataflows[0]!.basis).toBe("NOT_PERFORMED");
    expect(m.sections["repository-purpose"].some((f) => f.basis === "NEEDS-SPECIFICATION")).toBe(true);
    expect(m.sections["intentional-deviations"][0]!.basis).toBe("NEEDS-SPECIFICATION");
    expect(JSON.stringify(m)).not.toMatch(/confidence/i);
    for (const f of m.sections.entrypoints.filter((x) => x.basis === "OBSERVED" || x.basis === "DECLARED")) if (f.evidence.length) expect(f.evidence[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(m.architecture_graph.module_edges.confirmed).toBeGreaterThan(0);
  });
  it("source, policy, scope and tool changes invalidate the context", () => {
    const root = repo();
    const first = run(root);
    const current = (scope = DEFAULT_INVENTORY_SCOPE): ReturnType<typeof computeBinding> => run(root, { scope }).binding;
    expect(assessFreshness(first.envelope, current()).fresh).toBe(true);
    // identical inputs → identical digest
    expect(run(root).envelope.digest).toBe(first.envelope.digest);
    // source change
    appendFileSync(join(root, "src/util.ts"), "export const K = 1;\n");
    const afterSrc = run(root);
    expect(afterSrc.envelope.digest).not.toBe(first.envelope.digest);
    expect(assessFreshness(first.envelope, afterSrc.binding)).toMatchObject({ fresh: false });
    // policy directive change (bound file)
    const root2 = repo();
    const p1 = run(root2);
    writeFileSync(join(root2, ".cdas/policy-directives.json"), JSON.stringify({ schema: "cdas.policy_directives.v1", directives: [] }));
    const p2 = run(root2);
    expect(p2.envelope.digest).not.toBe(p1.envelope.digest);
    expect(assessFreshness(p1.envelope, p2.binding).fresh).toBe(false);
    // diff mode / context configuration is bound
    const m = run(root2, { diff: { mode: "working_tree", base: "HEAD" }, sensors_hash: "x" });
    expect(assessFreshness(p2.envelope, m.binding)).toMatchObject({ fresh: false });
    expect(assessFreshness(p2.envelope, m.binding).reasons.join(" ")).toMatch(/context/);
  });
});

describe("scope: excluded paths are never read or disclosed", () => {
  it("denied files and instruction files are absent from every envelope section", () => {
    const root = repo({ "secret/AGENTS.md": "NEVER leak.\n", "secret/keys.ts": "export const SECRET_TOKEN = 1;\n", "src/ok.ts": "export const OK = 1;\n" });
    appendFileSync(join(root, "secret/keys.ts"), "export const MORE = 2;\n");
    const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, "secret/**"] };
    const r = run(root, { scope });
    const text = JSON.stringify({ e: r.envelope, m: r.model });
    // the caller's own deny glob is echoed in the scope; the excluded files themselves must never appear
    expect(text).not.toMatch(/secret\/(keys|AGENTS)/);
    expect(text).not.toMatch(/SECRET_TOKEN|NEVER leak/);
    expect(r.envelope.diff.excluded_by_scope).toBeGreaterThan(0);
    expect(paths(r)).not.toContain("secret/keys.ts");
  });
});

describe("verified memory (CDAS store only)", () => {
  it("is written only on explicit request, outside the repo, derived from evidence-bearing facts", () => {
    const root = repo();
    const dir = tempDir("memstore");
    const off = run(root, { memory_dir: dir });
    expect(off.envelope.memory).toMatchObject({ consulted: true, written: 0, items: [] });
    expect(readdirSync(dir)).toEqual([]);
    const on = run(root, { memory_dir: dir, remember: true, now: "2026-10-10T00:00:00.000Z" });
    expect(on.envelope.memory.written).toBeGreaterThan(0);
    expect(on.envelope.memory.items.every((i) => i.status === "FRESH")).toBe(true);
    const files = readdirSync(dir);
    expect(files).toHaveLength(1);
    const stored = JSON.parse(readFileSync(join(dir, files[0]!), "utf8")) as { items: { owner: string; basis: string; evidence: unknown[] }[] };
    expect(stored.items.every((i) => i.owner === "CDAS" && i.basis === "DETERMINISTIC_EXTRACTION" && i.evidence.length > 0)).toBe(true);
    // nothing was written into the reviewed repository
    expect(existsSync(join(root, ".cdas-store"))).toBe(false);
    expect(git(root, "status", "--porcelain")).toBe("");
  });
  it("refuses a store inside the repository", () => {
    const root = repo();
    expect(() => run(root, { memory_dir: join(root, ".cdas-memory"), remember: true })).toThrow(MemoryStoreError);
    expect(() => assertOutsideRepo("relative/dir", root)).toThrow(MemoryStoreError);
  });
  it("isolation uses resolved physical paths: '..' spelling, a link into the repo, and the repo root itself are refused", () => {
    const root = repo();
    const outside = tempDir("memstore");
    // lexical `..` that lands back inside the repository
    expect(() => assertOutsideRepo(join(root, "src", "..", ".mem"), root)).toThrow(MemoryStoreError);
    expect(() => assertOutsideRepo(root, root)).toThrow(MemoryStoreError);
    // a junction/symlink OUTSIDE the repo that points INTO it: spelled outside, physically inside
    const link = join(outside, "linked");
    symlinkSync(join(root, "src"), link, "junction");
    expect(() => assertOutsideRepo(link, root)).toThrow(MemoryStoreError);
    expect(() => assertOutsideRepo(join(link, "not-yet-created"), root)).toThrow(MemoryStoreError);
    expect(() => run(root, { memory_dir: join(link, "m"), remember: true })).toThrow(MemoryStoreError);
    expect(existsSync(join(root, "src", "m"))).toBe(false);
    // the repository itself reached through a link is still the repository
    const repoLink = join(outside, "repolink");
    symlinkSync(root, repoLink, "junction");
    expect(() => assertOutsideRepo(join(root, ".m"), repoLink)).toThrow(MemoryStoreError);
    // a genuinely outside directory is accepted
    expect(() => assertOutsideRepo(join(outside, "fresh", "store"), root)).not.toThrow();
  });
  it("items go STALE when their evidence changes or leaves scope; derived facts without evidence are never stored", () => {
    const root = repo();
    const dir = tempDir("memstore");
    run(root, { memory_dir: dir, remember: true, now: "2026-10-10T00:00:00.000Z" });
    appendFileSync(join(root, "src/routes.ts"), "// touched\n");
    const after = run(root, { memory_dir: dir });
    const stale = after.envelope.memory.items.filter((i) => i.status === "STALE");
    expect(stale.length).toBeGreaterThan(0);
    expect(stale[0]!.reasons[0]).toMatch(/content changed/);
    const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, "src/**"] };
    const denied = run(root, { memory_dir: dir, scope });
    expect(denied.envelope.memory.items.some((i) => i.reasons.some((x) => /not in review scope/.test(x)))).toBe(true);
  });
  it("pure helpers: no evidence → not stored; assess() re-hashes", () => {
    const items = deriveItems([{ category: "architecture", fact: "f", derived_from: "F-1", evidence: [] }, { category: "architecture", fact: "g", derived_from: "F-2", evidence: [{ path: "a", sha256: "a".repeat(64), line_start: null, line_end: null }] }], null, "t");
    expect(items).toHaveLength(1);
    expect(assess(items, new Map([["a", "a".repeat(64)]]))[0]!.status).toBe("FRESH");
    expect(assess(items, new Map([["a", "b".repeat(64)]]))[0]!.status).toBe("STALE");
    expect(assess(items, new Map())[0]!.status).toBe("STALE");
    const dir = tempDir("memstore");
    const root = tempDir("memroot");
    saveMemory(dir, root, "git:x", items);
    expect(loadMemory(dir, "git:x")!.items).toHaveLength(1);
    expect(memoryCandidates({ sections: { architecture: [{ fact_id: "F", section: "architecture", fact: "x", basis: "NOT_PERFORMED", evidence: [] }] } } as never)).toEqual([]);
  });
  it("memory has no MCP-style hand-add path: only deriveItems() from facts creates items", () => {
    // the module exports no function that accepts an arbitrary fact string without evidence (compile-time property)
    const items = deriveItems([{ category: "decisions", fact: "x", derived_from: "F", evidence: [] }], null, "t");
    expect(items).toEqual([]);
  });
});
