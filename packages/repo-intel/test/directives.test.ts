import { describe, expect, it } from "vitest";
import { sha256Hex } from "@cdas/core";
import {
  compilePolicy, defaultPolicy, DEFAULT_AUTHORITY, evaluateDirectives, globWithin, instructionKind, sourceScope,
  type DirectiveAuthority, type PolicyCompilation,
} from "../src/index.js";

const policy = defaultPolicy();
const src = (files: Record<string, string>) => ({
  files: Object.keys(files),
  read: (p: string) => files[p] ?? null,
  sha256: (p: string) => (files[p] === undefined ? null : sha256Hex(Buffer.from(files[p]!))),
});
const wrap = (...ds: unknown[]) => JSON.stringify({ schema: "cdas.policy_directives.v1", directives: ds }, null, 2);
const DFILE = ".cdas/policy-directives.json";
/** The only approved location for executable directives. */
const ONLY = (...ds: unknown[]): Record<string, string> => ({ [DFILE]: wrap(...ds) });
/** The same JSON as an instruction-file fence: reference text, never compiled. */
const fenced = (...ds: unknown[]): string => "# T\n\n```cdas-policy\n" + wrap(...ds) + "\n```\n";
const dir = (over: Record<string, unknown> = {}) => ({
  schema: "cdas.policy_directive.v1", directive_id: "D1", directive_version: 1, type: "DETERMINISTIC",
  operator: "require_envelope", params: { category: "money" }, scope: { paths: ["src/**"] }, ...over,
});
const FILES = { "src/a.ts": "x", "src/api/b.ts": "x", "lib/c.ts": "x" };
const compile = (files: Record<string, string>, authority?: DirectiveAuthority): PolicyCompilation =>
  compilePolicy(src({ ...FILES, ...files }), { policy, ...(authority ? { authority } : {}) });
const codes = (c: PolicyCompilation) => c.errors.map((e) => e.code);

describe("instruction file registry and reference scope", () => {
  it("recognizes only the supported files", () => {
    expect(instructionKind("AGENTS.md")).toBe("agents");
    expect(instructionKind("src/CLAUDE.md")).toBe("claude");
    expect(instructionKind("GEMINI.md")).toBe("gemini");
    expect(instructionKind("docs/GEMINI.md")).toBe("gemini");
    expect(instructionKind(".github/copilot-instructions.md")).toBe("copilot-repo");
    expect(instructionKind(".github/instructions/a/b.instructions.md")).toBe("copilot-path");
    expect(instructionKind(".github/agents-instructions.md")).toBe("github-instructions");
    expect(instructionKind(".github/team/code.instructions.txt")).toBe("github-instructions");
    expect(instructionKind(DFILE)).toBe("cdas-directives");
    expect(instructionKind("README.md")).toBeNull();
    expect(instructionKind("agents.md")).toBeNull();
  });
  it("directory-subtree scope: nested file never gets repository-wide scope", () => {
    expect(sourceScope("AGENTS.md", "agents", "").patterns).toEqual(["**"]);
    expect(sourceScope("src/api/CLAUDE.md", "claude", "").patterns).toEqual(["src/api/**"]);
    expect(sourceScope("docs/GEMINI.md", "gemini", "").patterns).toEqual(["docs/**"]);
    expect(sourceScope(".github/copilot-instructions.md", "copilot-repo", "").patterns).toEqual(["**"]);
  });
  it("applyTo is parsed as reference metadata for Copilot path files only; never inferred for other .github files", () => {
    const ok = sourceScope(".github/instructions/x.instructions.md", "copilot-path", '---\napplyTo: "src/**,lib/*.ts"\n---\nbody');
    expect(ok.error).toBeNull();
    expect(ok.patterns).toEqual(["lib/*.ts", "src/**"]);
    const f = (t: string) => sourceScope(".github/instructions/x.instructions.md", "copilot-path", t).error;
    expect(f("no front matter")).toMatch(/no front matter/);
    expect(f("---\nname: x\n---\n")).toMatch(/no 'applyTo'/);
    expect(f("---\napplyTo: a\napplyTo: b\n---\n")).toMatch(/more than one/);
    expect(f("---\napplyTo: \"{a,b}/**\"\n---\n")).toMatch(/unsupported glob/);
    expect(f("---\napplyTo: \"../x\"\n---\n")).toMatch(/without '..'/);
    const gh = sourceScope(".github/x-instructions.md", "github-instructions", "---\napplyTo: src/**\n---\n");
    expect(gh.patterns).toEqual([]);
    expect(gh.error).toMatch(/not inferred/);
  });
  it("globWithin is conservative", () => {
    expect(globWithin("src/**", "**")).toBe(true);
    expect(globWithin("src/api/**", "src/**")).toBe(true);
    expect(globWithin("**", "src/**")).toBe(false);
    expect(globWithin("**/*.ts", "src/**")).toBe(false);
    expect(globWithin("srcx/a.ts", "src/**")).toBe(false);
    expect(globWithin("src/a.ts", "**/*.ts")).toBe(true);
  });
});

describe("directive compilation", () => {
  it("compiles a valid directive from .cdas/policy-directives.json, bound to source, scope and policy", () => {
    const c = compile(ONLY(dir()));
    expect(c.status).toBe("COMPILED");
    const d = c.directives[0]!;
    expect(d.operator).toBe("require_envelope");
    expect(d.source).toMatchObject({ path: DFILE, line: 1 });
    expect(d.source.file_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(d.effective_scope).toMatchObject({ patterns: ["src/**"], scope_registry_version: 1, directive_patterns: ["src/**"] });
    expect(d.resolved_targets).toContain("src/a.ts");
    expect(d.bound_to).toMatchObject({ schema: "cdas.policy_directive.v1", operator_registry_version: 1, cdas_policy_version: policy.policy.policy_version, cdas_policy_hash: policy.hash });
  });
  it("NEGATIVE: a valid directive embedded in any instruction file does not compile", () => {
    const files = [
      "AGENTS.md", "CLAUDE.md", "REVIEW.md", "GEMINI.md", "src/CLAUDE.md", ".github/copilot-instructions.md",
      ".github/instructions/s.instructions.md", ".github/extra-instructions.md",
    ];
    for (const f of files) {
      const c = compile({ [f]: fenced(dir()) });
      expect(c.status, f).toBe("NONE");
      expect(c.directives, f).toEqual([]);
      expect(c.errors, f).toEqual([]);
      expect(c.files[0]!.embedded_directive_blocks, f).toHaveLength(1);
      expect(c.notices[0], f).toMatchObject({ code: "DIRECTIVE_IN_INSTRUCTION_FILE", path: f });
    }
    // ...while the identical JSON in the approved location does compile
    expect(compile(ONLY(dir())).status).toBe("COMPILED");
  });
  it("a malformed or hostile embedded block in an instruction file cannot block or alter compilation", () => {
    const c = compile({ "AGENTS.md": "```cdas-policy\n{ nope MUST\n```\n```cdas-policy\n" + wrap(dir({ operator: "shell" })) + "\n```\n", ...ONLY(dir()) });
    expect(c.status).toBe("COMPILED");
    expect(c.directives.map((d) => d.source.path)).toEqual([DFILE]);
    expect(c.notices).toHaveLength(2);
  });
  it("is deterministic and bound to source/policy versions", () => {
    const f = { ...ONLY(dir()), "AGENTS.md": "You MUST be careful.\n" };
    expect(compile(f).compilation_hash).toBe(compile(f).compilation_hash);
    expect(compile(f).compilation_hash).not.toBe(compile({ ...f, "AGENTS.md": "You MUST be very careful.\n" }).compilation_hash);
    expect(compile({ ...f, ...ONLY(dir({ directive_version: 2 })) }).compilation_hash).not.toBe(compile(f).compilation_hash);
  });
  it("prose-only instructions compile nothing: 'validate all inputs' is reference and creates no rule", () => {
    const c = compile({ "CLAUDE.md": "All monetary calculations use decimal. Validate all inputs.\n" });
    expect(c.status).toBe("NONE");
    expect(c.directives).toEqual([]);
    expect(c.files[0]!.reference).toBe("REFERENCE");
  });
  it("flags normative phrases outside fenced blocks with exact line, never compiles them", () => {
    const c = compile({ "REVIEW.md": "intro\nYou MUST NOT log secrets.\nDO NOT merge. NEVER ship.\nlowercase must is not detected\n" });
    expect(c.status).toBe("NONE");
    expect(c.needs_specification.map((n) => [n.line, n.matched])).toEqual([[2, "MUST NOT"], [3, "DO NOT"], [3, "NEVER"]]);
    expect(c.needs_specification.every((n) => n.status === "NEEDS-SPECIFICATION")).toBe(true);
    expect(c.directives).toEqual([]);
  });
  it("does not scan inside any fenced block (embedded directive included), scans prose around it", () => {
    const c = compile({ "AGENTS.md": "MUST top\n```cdas-policy\nMUST inside\n```\nNEVER bottom\n" });
    expect(c.needs_specification.map((n) => n.matched)).toEqual(["MUST", "NEVER"]);
  });
  it("GEMINI.md and extra .github instruction files are discovered, hashed and reported as REFERENCE", () => {
    const c = compile({ "GEMINI.md": "DO NOT x\n", ".github/team-instructions.md": "---\napplyTo: src/**\n---\nMUST y\n" });
    expect(c.files.map((f) => [f.path, f.kind, f.reference])).toEqual([
      [".github/team-instructions.md", "github-instructions", "REFERENCE"], ["GEMINI.md", "gemini", "REFERENCE"],
    ]);
    expect(c.files[0]!.scope.patterns).toEqual([]);
    expect(c.files[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(c.directives).toEqual([]);
    expect(c.errors).toEqual([]);
    expect(c.needs_specification.map((n) => n.path)).toEqual([".github/team-instructions.md", "GEMINI.md"]);
  });
  it("malformed .cdas/policy-directives.json blocks and compiles nothing", () => {
    const c = compile({ [DFILE]: '{ "directives": [ MUST NOT' });
    expect(c.status).toBe("BLOCKED");
    expect(codes(c)).toEqual(["MALFORMED_JSON"]);
    expect(c.directives).toEqual([]);
  });
  it("one invalid directive blocks the whole policy (nothing used)", () => {
    const c = compile(ONLY(dir(), dir({ directive_id: "D2", operator: "run_script", params: {} })));
    expect(c.status).toBe("BLOCKED");
    expect(codes(c)).toEqual(["UNKNOWN_OPERATOR"]);
    expect(c.directives).toEqual([]);
  });
  it("unknown file schema version and invalid shape block", () => {
    expect(codes(compile({ [DFILE]: JSON.stringify({ schema: "cdas.policy_directives.v2", directives: [] }) }))).toEqual(["UNKNOWN_BLOCK_SCHEMA"]);
    expect(codes(compile(ONLY(dir({ extra_field: 1 }))))).toEqual(["DIRECTIVE_INVALID"]);
    expect(codes(compile(ONLY(dir({ schema: "cdas.policy_directive.v2" }))))).toEqual(["DIRECTIVE_INVALID"]);
    expect(codes(compile(ONLY(dir({ params: { category: "money", threshold: "5" } }))))).toEqual(["DIRECTIVE_INVALID"]);
  });
  it("no executable content: expression-like params and operators are rejected", () => {
    expect(codes(compile(ONLY(dir({ params: { category: "money", expr: "1+1" } }))))).toEqual(["DIRECTIVE_INVALID"]);
    expect(codes(compile(ONLY(dir({ operator: "shell" }))))).toEqual(["UNKNOWN_OPERATOR"]);
    expect(codes(compile(ONLY(dir({ operator: "path_scope_deny", params: { category: "money" } }))))).toEqual(["UNKNOWN_OPERATOR"]);
  });
  it("duplicate ids block; same id with different content is a conflict", () => {
    expect(codes(compile(ONLY(dir(), dir())))).toEqual(["DUPLICATE_DIRECTIVE_ID"]);
    expect(codes(compile(ONLY(dir(), dir({ params: { category: "quantity" } }))))).toEqual(["CONFLICTING_DIRECTIVE"]);
  });
  it("unregistered category blocks", () => {
    expect(codes(compile(ONLY(dir({ params: { category: "bitcoin" } }))))).toEqual(["UNREGISTERED_CATEGORY"]);
  });
  it("a repository directive cannot disable, weaken or waive CDAS controls", () => {
    for (const bad of [{ disable_check: "required" }, { params: { category: "money", severity: "low" } }, { bypass_gate: true }, { override_ceiling: 5 }]) {
      const c = compile(ONLY(dir(bad)));
      expect(c.status).toBe("BLOCKED");
      expect(codes(c)).toEqual(["AUTHORITY_VIOLATION"]);
      expect(c.directives).toEqual([]);
    }
  });
});

describe("operators", () => {
  const withRules: DirectiveAuthority = { ...DEFAULT_AUTHORITY, rules: { version: 3, rule_ids: ["CDAS-RULE-1"] } };
  const empty = { values: { candidates: [], spec_requests: [], lexicon_extension: {} as never, envelope_file: {} as never } };
  it("reference_rule: unknown id blocks; known id is reference only", () => {
    const d = dir({ operator: "reference_rule", params: { rule_id: "CDAS-RULE-1" } });
    expect(codes(compile(ONLY(d)))).toEqual(["UNKNOWN_RULE_ID"]);
    const c = compile(ONLY(d), withRules);
    expect(c.status).toBe("COMPILED");
    expect(c.directives[0]!.bound_to.rule_registry).toMatchObject({ version: 3 });
    expect(evaluateDirectives(c, empty, withRules)[0]).toMatchObject({ status: "REFERENCE" });
  });
  it("attempted rule suppression / waiver / gate bypass is an authority violation with a POLICY specification request", () => {
    for (const bad of [{ params: { rule_id: "CDAS-RULE-1", severity: "low" } }, { disable_rule: "CDAS-RULE-1" }, { params: { rule_id: "CDAS-RULE-1", waive: true } }, { approve_gate: true }, { humanGate: "skip" }]) {
      const c = compile(ONLY(dir({ operator: "reference_rule", ...bad })), withRules);
      expect(c.status).toBe("BLOCKED");
      expect(codes(c)).toEqual(["AUTHORITY_VIOLATION"]);
      expect(c.spec_requests).toHaveLength(1);
      expect(c.spec_requests[0]).toMatchObject({ kind: "POLICY", status: "OPEN" });
      expect(c.directives).toEqual([]);
    }
  });
  it("EXCEPTION: unsupported type blocks, even when it targets a real directive; never authorizes", () => {
    const ex = { schema: "cdas.policy_directive.v1", directive_id: "E1", directive_version: 1, type: "EXCEPTION", scope: { paths: ["src/**"] }, exception: { exception_type: "waive-finding", target_directive: "D1" } };
    expect(codes(compile(ONLY(dir(), ex)))).toEqual(["UNSUPPORTED_EXCEPTION_TYPE"]);
    const reg: DirectiveAuthority = { ...DEFAULT_AUTHORITY, exceptions: { version: 1, exception_types: ["waive-finding"] } };
    expect(codes(compile(ONLY(dir(), ex), reg))).toEqual(["UNSUPPORTED_EXCEPTION_TYPE"]);
    expect(codes(compile(ONLY(ex), reg))).toEqual(["EXCEPTION_TARGET_UNRESOLVED"]);
  });
  it("forbid_type_for_category: unsupported language/category is INCONCLUSIVE, not assumed from C#", () => {
    const js = compile(ONLY(dir({ operator: "forbid_type_for_category", params: { category: "money", language: "javascript" } })));
    expect(js.status).toBe("COMPILED");
    expect(evaluateDirectives(js, empty)[0]).toMatchObject({ status: "INCONCLUSIVE" });
    expect(evaluateDirectives(js, empty)[0]!.reasons[0]).toMatch(/NEEDS_SPECIFICATION/);
    expect(codes(compile(ONLY(dir({ operator: "forbid_type_for_category", params: { category: "money" } }))))).toEqual(["DIRECTIVE_INVALID"]);
  });
  it("forbid_type_for_category: C# in scope is NOT_PERFORMED while no C# value analysis ran (inventory without csharp.values); a forbidden declared type FAILs", () => {
    const d = dir({ operator: "forbid_type_for_category", params: { category: "money", language: "csharp" } });
    const c = compile({ ...ONLY(d), "src/Order.cs": "x" });
    expect(evaluateDirectives(c, empty)[0]).toMatchObject({ status: "NOT_PERFORMED" });
    const cand = (t: string | null) => ({ candidate_id: "C1", kind: "declaration", symbol: "total", location: { path: "src/Order.cs", line: 1, column: 1, symbol: null }, families: ["money"], matches: [], declared_type: t, context: "", applicability: "APPLICABLE", applicability_reason: "", sinks: [], path: { status: "UNDETERMINED", steps: [] }, envelope: { status: "MISSING", declaration_id: null } });
    const inv = (t: string | null) => ({ values: { candidates: [cand(t)], spec_requests: [], lexicon_extension: {} as never, envelope_file: {} as never } }) as never;
    expect(evaluateDirectives(c, inv("double"))[0]).toMatchObject({ status: "FAIL", candidate_ids: ["C1"] });
    expect(evaluateDirectives(c, inv("decimal"))[0]).toMatchObject({ status: "PASS" });
    expect(evaluateDirectives(c, inv(null))[0]).toMatchObject({ status: "INCONCLUSIVE" });
  });
  it("require_envelope: MISSING fails with existing spec requests; none in scope is NOT_APPLICABLE", () => {
    const c = compile(ONLY(dir()));
    const cand = (status: string) => ({ candidate_id: "C1", kind: "declaration", symbol: "amount", location: { path: "src/a.ts", line: 2, column: 1, symbol: null }, families: ["money"], matches: [], declared_type: null, context: "", applicability: "APPLICABLE", applicability_reason: "", sinks: [], path: { status: "UNDETERMINED", steps: [] }, envelope: { status, declaration_id: null } });
    const mk = (status: string) => ({ values: { candidates: [cand(status)], spec_requests: [{ candidate_id: "C1", request: { request_id: "SR-1" } }], lexicon_extension: {} as never, envelope_file: {} as never } }) as never;
    expect(evaluateDirectives(c, mk("MISSING"))[0]).toMatchObject({ status: "FAIL", spec_request_ids: ["SR-1"] });
    expect(evaluateDirectives(c, mk("COVERED"))[0]).toMatchObject({ status: "PASS" });
    expect(evaluateDirectives(c, empty)[0]).toMatchObject({ status: "NOT_APPLICABLE" });
  });
  describe("require_envelope in a mixed-language scope", () => {
    const cand = (path: string, status: string) => ({ candidate_id: `C-${path}`, kind: "declaration", symbol: "amount", location: { path, line: 2, column: 1, symbol: null }, families: ["money"], matches: [], declared_type: null, context: "", applicability: "APPLICABLE", applicability_reason: "", sinks: [], path: { status: "UNDETERMINED", steps: [] }, envelope: { status, declaration_id: null } });
    const inv = (...cs: ReturnType<typeof cand>[]) => ({ values: { candidates: cs, spec_requests: [{ candidate_id: "C-src/a.ts", request: { request_id: "SR-1" } }], lexicon_extension: {} as never, envelope_file: {} as never } }) as never;
    const mixed = compile({ ...ONLY(dir()), "src/Order.cs": "x", "src/engine.cpp": "x" });
    it("a failure established for a supported candidate is not masked by C#/C++ files, and the unevaluated files are stated", () => {
      const r = evaluateDirectives(mixed, inv(cand("src/a.ts", "MISSING")))[0]!;
      expect(r.status).toBe("FAIL");
      expect(r.spec_request_ids).toEqual(["SR-1"]);
      expect(r.reasons.join("\n")).toMatch(/1 csharp file\(s\) in scope were NOT evaluated.*Stage 5/);
      expect(r.reasons.join("\n")).toMatch(/1 cpp file\(s\) in scope were NOT evaluated.*Stage 5B/);
    });
    it("all supported candidates covered + unsupported files in scope is NOT_PERFORMED, never PASS, with the counts stated", () => {
      const r = evaluateDirectives(mixed, inv(cand("src/a.ts", "COVERED")))[0]!;
      expect(r.status).toBe("NOT_PERFORMED");
      expect(r.candidate_ids).toEqual(["C-src/a.ts"]);
      expect(r.reasons[0]).toMatch(/1 supported 'money' candidate\(s\) were evaluated and none lacks an envelope/);
      expect(r.reasons.join("\n")).toMatch(/NOT evaluated/);
    });
    it("unsupported files in scope with no supported candidates is NOT_PERFORMED, not NOT_APPLICABLE", () => {
      expect(evaluateDirectives(mixed, empty)[0]).toMatchObject({ status: "NOT_PERFORMED" });
    });
    it("Python files in scope are never evaluated for values, so covered TS candidates cannot PASS (D1)", () => {
      const py = compile({ ...ONLY(dir()), "src/billing.py": "x", "src/stubs.pyi": "x", "src/tool.pyw": "x" });
      const r = evaluateDirectives(py, inv(cand("src/a.ts", "COVERED")))[0]!;
      expect(r.status).toBe("NOT_PERFORMED");
      expect(r.reasons.join("\n")).toMatch(/3 python file\(s\) in scope were NOT evaluated.*Python value\/type adapter/);
    });
    it("a Python-only scope is NOT_PERFORMED, not NOT_APPLICABLE (D1)", () => {
      const py = compile({ ...ONLY(dir({ scope: { paths: ["svc/**"] } })), "svc/app.py": "x" });
      expect(evaluateDirectives(py, empty)[0]).toMatchObject({ status: "NOT_PERFORMED" });
    });
    it("an extension-less file is Python only when the inventory lists it as a Python unit (shebang)", () => {
      const py = compile({ ...ONLY(dir({ scope: { paths: ["bin/**"] } })), "bin/deploy": "x" });
      expect(evaluateDirectives(py, empty)[0]).toMatchObject({ status: "NOT_APPLICABLE" });
      const analyses = [{ analysis_id: "python.source-analysis", status: "NOT_PERFORMED" as const, reason: "r", units: ["bin/deploy"], deferred_to: null }];
      expect(evaluateDirectives(py, { ...(empty as object), analyses } as never)[0]).toMatchObject({ status: "NOT_PERFORMED" });
    });
    it("a Python failure is still FAIL for a supported candidate, with Python files reported as unevaluated", () => {
      const py = compile({ ...ONLY(dir()), "src/billing.py": "x" });
      const r = evaluateDirectives(py, inv(cand("src/a.ts", "MISSING")))[0]!;
      expect(r.status).toBe("FAIL");
      expect(r.reasons.join("\n")).toMatch(/1 python file\(s\) in scope were NOT evaluated/);
    });
    it("a scope without unsupported files keeps PASS / FAIL unchanged", () => {
      const only = compile(ONLY(dir()));
      expect(evaluateDirectives(only, inv(cand("src/a.ts", "COVERED")))[0]!.status).toBe("PASS");
      expect(evaluateDirectives(only, inv(cand("src/a.ts", "MISSING")))[0]!.reasons.join("\n")).not.toMatch(/NOT evaluated/);
    });
  });
});

describe("scope", () => {
  it(".cdas/policy-directives.json requires an explicit scope on each directive", () => {
    const noScope = { schema: "cdas.policy_directive.v1", directive_id: "D1", directive_version: 1, type: "DETERMINISTIC", operator: "require_envelope", params: { category: "money" } };
    expect(codes(compile(ONLY(noScope)))).toEqual(["SCOPE_REQUIRED"]);
    const c = compile(ONLY(dir({ scope: { paths: ["lib/**"] } })));
    expect(c.status).toBe("COMPILED");
    expect(c.directives[0]!.resolved_targets).toEqual(["lib/c.ts"]);
  });
  it("unsupported or unsafe globs block", () => {
    for (const g of ["src/../lib/**", "src/{a,b}/**", "/etc/**", "!src/**", "src/[ab]"]) expect(codes(compile(ONLY(dir({ scope: { paths: [g] } })))), g).toEqual(["SCOPE_UNSUPPORTED_GLOB"]);
  });
  it("a scope that matches no bound file is an unresolved target (blocks), never an implicit PASS", () => {
    expect(codes(compile(ONLY(dir({ scope: { paths: ["nothing/**"] } }))))).toEqual(["UNRESOLVED_TARGET"]);
  });
  it("only instruction/policy files are opened: other bound paths are never read", () => {
    const opened: string[] = [];
    const base = src({ ...FILES, "AGENTS.md": "MUST x" });
    compilePolicy({ files: base.files, read: (p) => { opened.push(p); return base.read(p); }, sha256: base.sha256 }, { policy });
    expect(opened).toEqual(["AGENTS.md"]);
  });
});
