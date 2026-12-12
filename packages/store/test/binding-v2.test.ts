import { describe, expect, it } from "vitest";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalJson, DEFAULT_LIMITS, fixedClock, hashJson } from "@cdas/core";
import {
  AuditLog, bindingHash, BINDING_SCHEMA, BINDING_SCHEMA_V1, computeBinding, initialState, RunStore, SourceBindingSchema,
  SourceBindingV1Schema, StoredBindingSchema, TransitionError, UnsupportedSchemaError,
  type CompletePhaseInput, type ScopeSpec, type SourceBinding, type SourceBindingV1,
} from "../src/index.js";
import { fixtureRepo, git, tempDir, write } from "./helpers.js";

/**
 * Non-Git support, step F2 (and the v2 representation it requires): `dirty` is `boolean | null`, `cdas.binding.v2` is the only
 * schema written, persisted `cdas.binding.v1` runs stay readable and are never upgraded, unknown schema versions are rejected
 * with an explicit UNSUPPORTED_SCHEMA result.
 */

const scope: ScopeSpec = { allow: ["src/"], deny: [], tools: ["read"] };
const components = { rule_set: "rs1", policy: "p1", context: "c1", config: "cfg1" };
const bind = (root: string): SourceBinding => computeBinding({ root, scope, components, tools: [{ name: "git", version: "fixture" }], env: { os: "test" } });
const T = "2026-01-01T00:00:00.000Z";
const FILES = { "src/a.cs": "class A {}\n" };

describe("F2: dirty is true / false / null and never inferred", () => {
  it("a directory that is not a Git work tree reports dirty = null (unknown), never false", () => {
    const root = tempDir("plain");
    write(root, FILES);
    const b = bind(root);
    expect(b.repo.vcs).toBe("none");
    expect(b.dirty).toBeNull();
    expect(b.schema).toBe(BINDING_SCHEMA);
    expect(SourceBindingSchema.parse(b).dirty).toBeNull();
  });

  it("a clean Git work tree is positively false", () => {
    expect(bind(fixtureRepo(FILES)).dirty).toBe(false);
  });

  it("an uncommitted change or an untracked file is true", () => {
    const root = fixtureRepo(FILES);
    write(root, { "src/a.cs": "class A { int x; }\n" });
    expect(bind(root).dirty).toBe(true);
    const root2 = fixtureRepo(FILES);
    write(root2, { "src/new.cs": "class N {}\n" });
    expect(bind(root2).dirty).toBe(true);
  });

  it("a Git repository with no commit keeps today's behavior: dirty = true (pinned, deliberately unchanged)", () => {
    const root = tempDir("nocommit");
    git(root, "init", "-q");
    write(root, FILES);
    const b = bind(root);
    expect([b.repo.vcs, b.head, b.dirty]).toEqual(["git", null, true]);
  });

  it("the subject hash is independent of dirty and of the schema id (Git and non-Git subjects stay comparable)", () => {
    const root = tempDir("plain");
    write(root, FILES);
    const b = bind(root);
    const again = bind(root);
    expect(again.subject_hash).toBe(b.subject_hash);
    expect(b.subject_hash).toBe(hashJson({ repo: b.repo, base: b.base, head: b.head, files: b.files, changed_files: b.changed_files }));
  });

  it("two bindings of the same non-Git directory are byte-identical (deterministic)", () => {
    const root = tempDir("plain");
    write(root, FILES);
    expect(canonicalJson(bind(root))).toBe(canonicalJson(bind(root)));
  });

  it("v2 accepts null only through the v2 schema: the v1 schema still requires a boolean", () => {
    const root = tempDir("plain");
    write(root, FILES);
    const b = bind(root);
    expect(SourceBindingV1Schema.safeParse({ ...b, schema: BINDING_SCHEMA_V1 }).success).toBe(false);
    expect(SourceBindingV1Schema.safeParse({ ...b, schema: BINDING_SCHEMA_V1, dirty: false }).success).toBe(true);
    expect(SourceBindingSchema.safeParse({ ...b, schema: BINDING_SCHEMA_V1, dirty: false }).success).toBe(false);
  });
});

describe("new run bindings enforce the shared codebase file-type allowlist", () => {
  it("accepts an extensionless shebang script already admitted by computeBinding", () => {
    const root = tempDir("shebang");
    write(root, { "scripts/deploy": "#!/usr/bin/env bash\necho deploy\n" });
    const scriptScope: ScopeSpec = { allow: ["scripts/"], deny: [], tools: ["read"] };
    const binding = computeBinding({ root, scope: scriptScope, components, tools: [], env: { os: "test" } });
    expect(binding.files.map((file) => file.path)).toContain("scripts/deploy");
    const store = new RunStore(tempDir("store"), fixedClock(T));
    expect(() => store.createRun({ binding, reviewRoot: root, mode: "SOURCE_ONLY" })).not.toThrow();
  });

  it("refuses a caller-constructed binding containing a non-allowlisted file", () => {
    const root = tempDir("plain");
    write(root, FILES);
    const valid = bind(root);
    const files = [...valid.files, { path: "case.db", sha256: "3".repeat(64) }].sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
    const invalid: SourceBinding = { ...valid, files, subject_hash: hashJson({ repo: valid.repo, base: valid.base, head: valid.head, files, changed_files: valid.changed_files }) };
    const store = new RunStore(tempDir("store"), fixedClock(T));
    expect(() => store.createRun({ binding: invalid, reviewRoot: root, mode: "SOURCE_ONLY" })).toThrow(/outside the accepted codebase file-type allowlist/);
    expect(store.listRuns()).toEqual([]);
  });
});

/** A v1 binding exactly as the previous version persisted it (fully literal: no Git, no clock). */
const V1: SourceBindingV1 = {
  schema: "cdas.binding.v1",
  repo: { vcs: "none", identity: "none" },
  base: null, head: null, dirty: false,
  files: [{ path: "src/a.cs", sha256: "1".repeat(64) }],
  changed_files: [],
  components, tools: [{ name: "git", version: "fixture" }], env: { os: "test" }, scope,
  limits: { ...DEFAULT_LIMITS },
  subject_hash: "2".repeat(64),
};

/** Seed a run the way the previous version wrote it: v1 binding.json, hash chained into the audit log. */
function seedV1Run(storeDir: string, binding: SourceBindingV1, reviewRoot: string): string {
  const run_id = "R-000001";
  const dir = join(storeDir, "runs", run_id);
  mkdirSync(join(dir, "evidence"), { recursive: true });
  writeFileSync(join(dir, "binding.json"), `${canonicalJson(binding)}\n`);
  const binding_hash = bindingHash(binding);
  const state = initialState({ run_id, mode: "SOURCE_ONLY", subject_hash: binding.subject_hash, binding_hash, max_iterations: 3 });
  new AuditLog(join(dir, "audit.jsonl"), fixedClock(T), DEFAULT_LIMITS).append("RUN_CREATED", { state, review_root: reviewRoot, binding_hash });
  writeFileSync(join(dir, "state.json"), `${canonicalJson(state)}\n`);
  writeFileSync(join(storeDir, "index.json"), `${canonicalJson({ schema: "cdas.run_index.v1", runs: [{ run_id, subject_hash: binding.subject_hash }] })}\n`);
  return run_id;
}

describe("persisted v1 runs", () => {
  it("a v1 binding is still valid under the stored-binding schema and keeps its own hash (only the schema id differs from v2)", () => {
    expect(StoredBindingSchema.parse(V1)).toEqual(V1);
    // The v2 representation of the same facts differs ONLY by the schema id: this is the whole cause of the hash change.
    const asV2 = { ...V1, schema: BINDING_SCHEMA };
    expect(bindingHash(asV2)).not.toBe(bindingHash(V1));
    expect(hashJson({ ...asV2, schema: BINDING_SCHEMA_V1 })).toBe(bindingHash(V1));
    expect(bindingHash(V1)).toBe(hashJson(V1));
  });

  it("is readable through the store and returned as v1 (never upgraded, dirty stays false)", () => {
    const storeDir = tempDir("store");
    const id = seedV1Run(storeDir, V1, tempDir("rev"));
    const store = new RunStore(storeDir, fixedClock(T));
    const read = store.binding(id);
    expect(read.schema).toBe("cdas.binding.v1");
    expect(read).toEqual(V1);
    expect(store.state(id).binding_hash).toBe(bindingHash(V1));
    // The persisted bytes are untouched by reading.
    expect(readFileSync(join(storeDir, "runs", id, "binding.json"), "utf8")).toBe(`${canonicalJson(V1)}\n`);
  });

  it("completing a v1 run against a v2 current binding fails closed with STALE_SUBJECT, naming the schema change", () => {
    const root = fixtureRepo(FILES);
    const current = bind(root);
    // A v1 run of the SAME subject: only the schema/representation differs.
    const v1 = { ...V1, repo: current.repo, head: current.head, base: current.base, files: current.files, changed_files: current.changed_files,
      subject_hash: current.subject_hash, dirty: current.dirty === null ? false : current.dirty };
    const storeDir = tempDir("store");
    const id = seedV1Run(storeDir, SourceBindingV1Schema.parse(v1), root);
    const store = new RunStore(storeDir, fixedClock(T));
    const d = store.directive(id);
    if (d.kind !== "RUN_PHASE") throw new Error("expected RUN_PHASE");
    const input: CompletePhaseInput = { phase: d.phase, iteration: d.iteration, status: "COMPLETED", open_findings: 0, reason: "ok", started: T, evidence: [], current };
    let err: unknown;
    try { store.completePhase(id, input); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(TransitionError);
    expect((err as TransitionError).code).toBe("STALE_SUBJECT");
    expect((err as TransitionError).message).toMatch(/binding schema version changed \(cdas\.binding\.v1 -> cdas\.binding\.v2/);
    // No receipt was written and the run was not advanced.
    expect(store.state(id).history).toHaveLength(0);
  });

  it("a v1 run whose SUBJECT changed is STALE_SUBJECT for the subject, as before", () => {
    const root = fixtureRepo(FILES);
    const before = bind(root);
    const v1 = SourceBindingV1Schema.parse({ ...V1, repo: before.repo, head: before.head, base: before.base, files: before.files,
      changed_files: before.changed_files, subject_hash: before.subject_hash, dirty: false });
    const storeDir = tempDir("store");
    const id = seedV1Run(storeDir, v1, root);
    write(root, { "src/a.cs": "class A { /* edited */ }\n" });
    const store = new RunStore(storeDir, fixedClock(T));
    const d = store.directive(id);
    if (d.kind !== "RUN_PHASE") throw new Error("expected RUN_PHASE");
    expect(() => store.completePhase(id, { phase: d.phase, iteration: d.iteration, status: "COMPLETED", open_findings: 0, reason: "ok", started: T, evidence: [], current: bind(root) }))
      .toThrow(/STALE_SUBJECT: source changed/);
  });

  it("evidence from a v1 run is never reported fresh against a v2 binding, even when every dependency hash is equal", () => {
    const root = fixtureRepo(FILES);
    const current = bind(root);
    const v1 = SourceBindingV1Schema.parse({ ...V1, repo: current.repo, head: current.head, base: current.base, files: current.files,
      changed_files: current.changed_files, subject_hash: current.subject_hash, dirty: false, components: current.components, tools: current.tools, env: current.env });
    const storeDir = tempDir("store");
    const id = seedV1Run(storeDir, v1, root);
    const store = new RunStore(storeDir, fixedClock(T));
    // No receipts yet: with a matching schema the report would be empty; with a mismatch it must still be STALE overall.
    const fr = store.freshness(id, current);
    expect(fr.status).toBe("STALE");
  });

  it("a v1 binding cannot be supplied for a NEW run: explicit, typed, readable-but-not-writable", () => {
    const storeDir = tempDir("store");
    const store = new RunStore(storeDir, fixedClock(T));
    let err: unknown;
    try { store.createRun({ binding: V1 as unknown as SourceBinding, reviewRoot: tempDir("rev"), mode: "SOURCE_ONLY" }); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(UnsupportedSchemaError);
    expect(err).toMatchObject({ code: "UNSUPPORTED_SCHEMA", artifact: "binding", found: "cdas.binding.v1", readable_not_writable: true });
    expect(store.listRuns()).toEqual([]);
  });

  it("new runs persist v2 only", () => {
    const root = tempDir("plain");
    write(root, FILES);
    const storeDir = tempDir("store");
    const store = new RunStore(storeDir, fixedClock(T));
    const { run_id } = store.createRun({ binding: bind(root), reviewRoot: root, mode: "SOURCE_ONLY" });
    const text = readFileSync(join(storeDir, "runs", run_id, "binding.json"), "utf8");
    expect(JSON.parse(text)).toMatchObject({ schema: "cdas.binding.v2", dirty: null });
    expect(store.binding(run_id).dirty).toBeNull();
  });
});

describe("unknown schema versions are an explicit unsupported-schema result", () => {
  it("a persisted binding with an unknown version is UNSUPPORTED_SCHEMA, not a generic parse failure and not reinterpreted", () => {
    const root = tempDir("plain");
    write(root, FILES);
    const storeDir = tempDir("store");
    const store = new RunStore(storeDir, fixedClock(T));
    const { run_id } = store.createRun({ binding: bind(root), reviewRoot: root, mode: "SOURCE_ONLY" });
    const p = join(storeDir, "runs", run_id, "binding.json");
    const original = readFileSync(p, "utf8");
    writeFileSync(p, original.replace('"cdas.binding.v2"', '"cdas.binding.v3"'));
    let err: unknown;
    try { store.binding(run_id); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(UnsupportedSchemaError);
    expect(err).toMatchObject({ code: "UNSUPPORTED_SCHEMA", artifact: "binding", found: "cdas.binding.v3", supported: ["cdas.binding.v1", "cdas.binding.v2"], readable_not_writable: false });
    expect((err as Error).message).toContain("UNSUPPORTED_SCHEMA");
    expect((err as Error).message).toContain("no migration or reinterpretation");
    // Not silently rewritten.
    expect(readFileSync(p, "utf8")).toContain("cdas.binding.v3");
  });

  it("a supplied current binding with an unknown or missing version is rejected the same way", () => {
    const root = tempDir("plain");
    write(root, FILES);
    const store = new RunStore(tempDir("store"), fixedClock(T));
    const b = bind(root);
    for (const bad of [{ ...b, schema: "cdas.binding.v3" }, { ...b, schema: undefined }, { ...b, schema: "cdas.binding.v0" }]) {
      let err: unknown;
      try { store.createRun({ binding: bad as unknown as SourceBinding, reviewRoot: root, mode: "SOURCE_ONLY" }); } catch (e) { err = e; }
      expect(err).toBeInstanceOf(UnsupportedSchemaError);
      expect(err).toMatchObject({ code: "UNSUPPORTED_SCHEMA", readable_not_writable: false });
    }
  });
});
