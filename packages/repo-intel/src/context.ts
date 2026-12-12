import { z } from "zod";
import { hashJson } from "@cdas/core";
import type { SourceBinding } from "@cdas/store";
import { buildCodeIndex, CODE_INDEX_EXTRACTOR, type CallEdge, type CodeIndex, type SymbolDef } from "./code-index.js";
import type { ModuleGraph } from "./ast.js";
import { languageOf, pythonPathsOf, type PolicyCompilation } from "./directives.js";
import type { Diff } from "./diff.js";
import { assess, MEMORY_CATEGORIES, type MemoryAssessment, type MemoryCandidate, type MemoryItem } from "./memory.js";
import { buildPatternCatalog, PATTERN_EXTRACTOR, type PatternCatalog } from "./patterns.js";
import type { Inventory } from "./schemas.js";
import { byCodeUnit } from "./source.js";

/**
 * Stage 4b repository context model (§48.5) and the diff-first Review Context Envelope (§48.2).
 * Every item carries provenance: source path and range, the bound sha256 of that file, the source commit, the
 * extractor and version, and a status. There is no model confidence anywhere; `basis` says how a fact was obtained.
 */

/**
 * v2 (non-Git support): `source.dirty` is `boolean | null` (null = unknown, no version control) and `freshness` carries a
 * `baseline` sibling that states, independently of binding currency, whether a revision baseline/diff exists.
 */
export const CONTEXT_SCHEMA = "cdas.review_context.v2";
export const CONTEXT_MODEL_SCHEMA = "cdas.repo_context.v1";
export const CONTEXT_EXTRACTOR = { name: "cdas.repo-intel.context", version: "1" } as const;

/* ---------- provenance & facts ---------- */

export const ProvenanceSchema = z.object({
  path: z.string(),
  line_start: z.number().int().positive().nullable(),
  line_end: z.number().int().positive().nullable(),
  symbol: z.string().nullable(),
  /** sha256 of the bound file this item was read from (null only for items with no single source file). */
  sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable(),
  source_commit: z.string().nullable(),
  extractor: z.object({ name: z.string(), version: z.string() }),
  status: z.enum(["CONFIRMED", "UNRESOLVED", "NOT_PERFORMED", "NOT_APPLICABLE", "INCONCLUSIVE", "REFERENCE", "NEEDS-SPECIFICATION", "NOT_AVAILABLE"]),
});
export type Provenance = z.infer<typeof ProvenanceSchema>;

export const SECTIONS = [
  "repository-purpose", "architecture", "components", "entrypoints", "dataflows", "dependencies", "patterns",
  "intentional-deviations", "coding-standards", "testing-model", "security-model", "context-manifest",
] as const;
export type Section = (typeof SECTIONS)[number];

export const FactSchema = z.object({
  fact_id: z.string(),
  section: z.enum(SECTIONS),
  fact: z.string(),
  basis: z.enum(["OBSERVED", "DECLARED", "NOT_PERFORMED", "NEEDS-SPECIFICATION"]),
  evidence: z.array(ProvenanceSchema),
});
export type Fact = z.infer<typeof FactSchema>;

export interface ContextInputs {
  binding: SourceBinding;
  inventory: Inventory;
  graph: ModuleGraph;
  policy: PolicyCompilation;
  commit: string | null;
}

/* ---------- context model ---------- */

const sha = (b: SourceBinding): Map<string, string> => new Map(b.files.map((f) => [f.path, f.sha256]));

export interface ContextModel {
  schema: typeof CONTEXT_MODEL_SCHEMA;
  extractor: { name: string; version: string };
  source_commit: string | null;
  sections: Record<Exclude<Section, "context-manifest">, Fact[]>;
  /** Component graph + module graph summary; every edge states whether it is confirmed or unresolved. */
  architecture_graph: {
    components: { component: string; kind: string; language: string; files: number }[];
    component_edges: { from: string; to: string; imports: number; status: "CONFIRMED" }[];
    module_edges: { confirmed: number; unresolved: number; external: number };
    unresolved_imports: { from_path: string; specifier: string }[];
    unresolved_dynamic_calls: number;
    basis: string;
  };
  patterns: PatternCatalog;
  manifest: { section: string; facts: number; digest: string }[];
  limitations: string[];
}

const Line = z.number().int().positive().nullable();
const PatternAttributesSchema = z.strictObject({ framework: z.string(), kind: z.string(), handler_kind: z.string(), middlewares: z.array(z.string()) });
const PatternCatalogSchema = z.strictObject({
  version: z.number().int(),
  basis: z.string(),
  patterns: z.array(z.strictObject({
    pattern_id: z.string(), group: z.string(), attributes: PatternAttributesSchema, group_size: z.number().int(), dominant: z.boolean(),
    examples: z.array(z.strictObject({ endpoint_id: z.string(), path: z.string(), line: Line, symbol: z.string().nullable() })),
  })),
  drifts: z.array(z.strictObject({
    drift_id: z.string(), pattern_id: z.string(), group: z.string(), endpoint_id: z.string(), path: z.string(), line: Line,
    differences: z.array(z.strictObject({
      attribute: z.enum(["framework", "kind", "handler_kind", "middlewares"]), expected: z.string(), observed: z.string(),
      missing: z.array(z.string()), extra: z.array(z.string()),
    })),
    status: z.literal("OBSERVED"), note: z.string(),
  })),
  groups_without_dominant_pattern: z.array(z.strictObject({ group: z.string(), size: z.number().int(), distinct_patterns: z.number().int() })),
  limitations: z.array(z.string()),
});

/** Runtime validation of the full context model returned beside the envelope (the envelope only embeds its manifest + digest). */
export const ContextModelSchema = z.strictObject({
  schema: z.literal(CONTEXT_MODEL_SCHEMA),
  extractor: z.strictObject({ name: z.string(), version: z.string() }),
  source_commit: z.string().nullable(),
  sections: z.strictObject({
    "repository-purpose": z.array(FactSchema), architecture: z.array(FactSchema), components: z.array(FactSchema),
    entrypoints: z.array(FactSchema), dataflows: z.array(FactSchema), dependencies: z.array(FactSchema), patterns: z.array(FactSchema),
    "intentional-deviations": z.array(FactSchema), "coding-standards": z.array(FactSchema), "testing-model": z.array(FactSchema),
    "security-model": z.array(FactSchema),
  }),
  architecture_graph: z.strictObject({
    components: z.array(z.strictObject({ component: z.string(), kind: z.string(), language: z.string(), files: z.number().int() })),
    component_edges: z.array(z.strictObject({ from: z.string(), to: z.string(), imports: z.number().int(), status: z.literal("CONFIRMED") })),
    module_edges: z.strictObject({ confirmed: z.number().int(), unresolved: z.number().int(), external: z.number().int() }),
    unresolved_imports: z.array(z.strictObject({ from_path: z.string(), specifier: z.string() })),
    unresolved_dynamic_calls: z.number().int(),
    basis: z.string(),
  }),
  patterns: PatternCatalogSchema,
  manifest: z.array(z.strictObject({ section: z.string(), facts: z.number().int(), digest: z.string() })),
  limitations: z.array(z.string()),
});

function ev(path: string, hashes: Map<string, string>, commit: string | null, extractor: { name: string; version: string }, status: Provenance["status"], range: [number, number] | null = null, symbol: string | null = null): Provenance {
  return { path, line_start: range?.[0] ?? null, line_end: range?.[1] ?? null, symbol, sha256: hashes.get(path) ?? null, source_commit: commit, extractor, status };
}

const TEST_FRAMEWORKS = ["vitest", "jest", "mocha", "ava", "tap", "jasmine", "playwright", "cypress", "supertest", "node:test"];

export function buildContextModel(i: ContextInputs, index: CodeIndex): ContextModel {
  const { binding, inventory, commit } = i;
  const h = sha(binding);
  const X = CONTEXT_EXTRACTOR;
  const fact = (section: Section, text: string, basis: Fact["basis"], evidence: Provenance[]): Fact =>
    ({ fact_id: `F-${hashJson({ section, text, p: evidence.map((e) => [e.path, e.line_start]) }).slice(0, 16)}`, section, fact: text, basis, evidence });
  const sections: ContextModel["sections"] = {
    "repository-purpose": [], architecture: [], components: [], entrypoints: [], dataflows: [], dependencies: [], patterns: [],
    "intentional-deviations": [], "coding-standards": [], "testing-model": [], "security-model": [],
  };

  /* purpose: only declared names; descriptive intent is never taken from prose */
  const projects = (inventory.inventory.projects as { path: string; format: string; language: string; name: string | null; status: string; dependencies: { name: string; version: string | null; scope: string }[]; frameworks: string[] }[])
    .slice().sort((a, b) => byCodeUnit(a.path, b.path));
  for (const p of projects.filter((x) => x.name)) sections["repository-purpose"].push(fact("repository-purpose", `project '${p.name}' is declared in ${p.path} (${p.format})`, "DECLARED", [ev(p.path, h, commit, X, "CONFIRMED")]));
  sections["repository-purpose"].push(fact("repository-purpose", "repository purpose is not declared in a CDAS-recognised structured source; prose in README or instruction files is not interpreted", "NEEDS-SPECIFICATION", []));

  /* components and architecture graph (nearest project directory owns a file) */
  const dirOf = (p: string): string => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
  const projectDirs = projects.filter((p) => p.format === "package.json" || p.language === "python" || p.format === "msbuild-csproj" || p.format === "msbuild-vcxproj")
    .map((p) => ({ dir: dirOf(p.path), p }));
  const owner = (path: string): string => {
    let best = "";
    let found = false;
    for (const d of projectDirs) if ((d.dir === "" || path === d.dir || path.startsWith(`${d.dir}/`)) && (!found || d.dir.length > best.length)) { best = d.dir; found = true; }
    return found ? (best === "" ? "." : best) : "(no project)";
  };
  const compFiles = new Map<string, { language: string; files: number }>();
  const pyPaths = pythonPathsOf(inventory.analyses);
  for (const f of binding.files) {
    const lang = languageOf(f.path, pyPaths);
    if (!lang) continue;
    const c = owner(f.path);
    const cur = compFiles.get(c) ?? { language: lang, files: 0 };
    cur.files++;
    compFiles.set(c, cur);
  }
  const components = [...compFiles.entries()].sort((a, b) => byCodeUnit(a[0], b[0])).map(([component, v]) => ({ component, kind: component === "(no project)" ? "unassigned" : `${v.language}-project`, language: v.language, files: v.files }));
  const edgeCount = new Map<string, number>();
  let confirmed = 0, unresolved = 0, external = 0;
  const unresolved_imports: { from_path: string; specifier: string }[] = [];
  for (const e of index.imports) {
    if (e.kind === "external") { external++; continue; }
    if (e.kind === "unresolved") { unresolved++; unresolved_imports.push({ from_path: e.from_path, specifier: e.specifier }); continue; }
    confirmed++;
    const a = owner(e.from_path), b = owner(e.to_path!);
    if (a !== b) edgeCount.set(`${a}\0${b}`, (edgeCount.get(`${a}\0${b}`) ?? 0) + 1);
  }
  const component_edges = [...edgeCount.entries()].sort((a, b) => byCodeUnit(a[0], b[0])).map(([k, n]) => { const [from, to] = k.split("\0") as [string, string]; return { from, to, imports: n, status: "CONFIRMED" as const }; });
  const dynCalls = Object.values(index.unresolved_dynamic_calls).reduce((a, b) => a + b, 0);

  for (const c of components) sections.components.push(fact("components", `component '${c.component}' (${c.kind}, ${c.language}) contains ${c.files} source file(s)`, "OBSERVED", []));
  for (const p of projects) sections.components.push(fact("components", `${p.format} '${p.path}' status ${p.status}${p.frameworks.length ? `; frameworks: ${[...p.frameworks].sort().join(", ")}` : ""}`, "OBSERVED", [ev(p.path, h, commit, X, "CONFIRMED")]));
  for (const e of component_edges) sections.architecture.push(fact("architecture", `component '${e.from}' imports component '${e.to}' (${e.imports} resolved relative import(s))`, "OBSERVED", []));
  sections.architecture.push(fact("architecture", `${confirmed} resolved internal import(s), ${unresolved} unresolved relative import(s), ${external} external package import(s); property-access and dynamic calls (${dynCalls}) are not resolved (no type information)`, "OBSERVED", []));
  if (unresolved) sections.architecture.push(fact("architecture", `${unresolved} relative import(s) did not resolve to a bound file: edges are UNRESOLVED and are not presented as confirmed`, "OBSERVED", unresolved_imports.slice(0, 50).map((u) => ev(u.from_path, h, commit, X, "UNRESOLVED"))));
  sections.architecture.push(fact("architecture", "C# architecture/dependency graphs need the Roslyn semantic model (project restore/build: Stage 8 sandbox) and C++ ones need Clang/CodeQL (Stage 5B): NOT_PERFORMED", "NOT_PERFORMED", []));

  /* entrypoints */
  for (const ep of inventory.inventory.entry_points) sections.entrypoints.push(fact("entrypoints", `${ep.kind} entry '${ep.value}' declared in ${ep.path}`, "DECLARED", [ev(ep.path, h, commit, X, "CONFIRMED", ep.line ? [ep.line, ep.line] : null)]));
  for (const e of inventory.endpoints.filter((x) => x.origin === "production" && (x.language === "node" || x.language === "csharp"))) {
    sections.entrypoints.push(fact("entrypoints", `${e.framework} ${e.kind} ${e.method ?? "*"} ${e.path ?? "(dynamic)"}${e.webhook ? " [webhook candidate]" : ""} (${e.status})`, "OBSERVED",
      [ev(e.registration.path, h, commit, X, e.status === "CLASSIFIED" ? "CONFIRMED" : "INCONCLUSIVE", e.registration.line ? [e.registration.line, e.registration.line] : null, e.registration.symbol)]));
  }
  for (const c of inventory.consumers.filter((x) => x.origin === "production"))
    sections.entrypoints.push(fact("entrypoints", `${c.framework} consumer of ${c.source ?? "(dynamic)"} (${c.status})`, "OBSERVED", [ev(c.registration.path, h, commit, X, c.status === "CLASSIFIED" ? "CONFIRMED" : "INCONCLUSIVE", c.registration.line ? [c.registration.line, c.registration.line] : null)]));
  sections.entrypoints.push(fact("entrypoints", "C# endpoints are syntax-level only (no semantic model; see the csharp.* analyses) and C++ endpoints are NOT_PERFORMED (Stage 5B); this list is not a complete endpoint inventory", "NOT_PERFORMED", []));

  sections.dataflows.push(fact("dataflows", "taint/dataflow and attack-graph analysis is NOT_PERFORMED until Stage 6", "NOT_PERFORMED", []));

  /* dependencies (declared) */
  for (const p of projects) for (const d of [...p.dependencies].sort((a, b) => byCodeUnit(a.name, b.name)))
    sections.dependencies.push(fact("dependencies", `${p.path} declares ${d.scope} dependency ${d.name}${d.version ? `@${d.version}` : ""}`, "DECLARED", [ev(p.path, h, commit, X, "CONFIRMED")]));
  sections.dependencies.push(fact("dependencies", "resolved versions, vulnerabilities and provenance require lockfile/SCA analysis (Stage 11): NOT_PERFORMED", "NOT_PERFORMED", []));

  /* patterns */
  const patterns = buildPatternCatalog(inventory.endpoints);
  for (const p of patterns.patterns.filter((x) => x.dominant))
    sections.patterns.push(fact("patterns", `${p.examples.length} of ${p.group_size} endpoints registered in ${p.group} share: framework ${p.attributes.framework}, handler ${p.attributes.handler_kind}, middlewares [${p.attributes.middlewares.join(", ")}]`, "OBSERVED", p.examples.map((x) => ev(x.path, h, commit, PATTERN_EXTRACTOR, "CONFIRMED", x.line ? [x.line, x.line] : null))));
  for (const d of patterns.drifts)
    sections.patterns.push(fact("patterns", `endpoint at ${d.path}:${d.line ?? "?"} differs from its group's dominant pattern: ${d.differences.map((x) => x.attribute).join(", ")}`, "OBSERVED", [ev(d.path, h, commit, PATTERN_EXTRACTOR, "CONFIRMED", d.line ? [d.line, d.line] : null)]));

  /* deviations: intent is never inferred */
  sections["intentional-deviations"].push(fact("intentional-deviations", "no intentional deviation is declared in a CDAS policy location; observed drift is not assumed to be intentional or unintentional", "NEEDS-SPECIFICATION", []));

  /* coding standards: compiled directives + reference files */
  for (const d of i.policy.directives)
    sections["coding-standards"].push(fact("coding-standards", `directive ${d.directive_id} (${d.operator}) scope [${d.effective_scope.patterns.join(", ")}] resolves ${d.resolved_targets.length} file(s)`, "DECLARED", [ev(d.source.path, h, commit, X, "CONFIRMED", [d.source.line, d.source.line])]));
  for (const f of i.policy.files.filter((x) => x.kind !== "cdas-directives"))
    sections["coding-standards"].push(fact("coding-standards", `reference instruction file ${f.path} (${f.kind}; scope ${f.scope.error ? "not determined" : f.scope.patterns.join(", ")}; ${f.normative_prose} flagged prose line(s), not policy)`, "OBSERVED", [ev(f.path, h, commit, X, "REFERENCE", f.line_range)]));

  /* testing model */
  for (const t of inventory.inventory.tests) sections["testing-model"].push(fact("testing-model", `test file ${t.path} (${t.evidence})`, "OBSERVED", [ev(t.path, h, commit, X, "CONFIRMED")]));
  for (const p of projects) for (const d of p.dependencies)
    if (TEST_FRAMEWORKS.includes(d.name)) sections["testing-model"].push(fact("testing-model", `${p.path} declares test dependency ${d.name}`, "DECLARED", [ev(p.path, h, commit, X, "CONFIRMED")]));
  sections["testing-model"].push(fact("testing-model", "test adequacy, assertion strength and runtime coverage are NOT_PERFORMED (Stage 8/9)", "NOT_PERFORMED", []));

  /* security model: static indicators only, no conclusions */
  for (const e of inventory.endpoints.filter((x) => x.webhook && x.origin === "production")) {
    sections["security-model"].push(fact("security-model", `webhook candidate ${e.method ?? "*"} ${e.path ?? "(dynamic)"} has static chain indicators only; runtime verification NOT_PERFORMED`, "OBSERVED", [ev(e.registration.path, h, commit, X, "CONFIRMED", e.registration.line ? [e.registration.line, e.registration.line] : null)]));
  }
  sections["security-model"].push(fact("security-model", "authentication, authorization, tenant isolation and trust-boundary analysis is NOT_PERFORMED (Stage 5/6/9); no security property is asserted", "NOT_PERFORMED", []));

  const manifest = (Object.keys(sections) as (keyof typeof sections)[]).sort(byCodeUnit).map((s) => ({ section: s, facts: sections[s].length, digest: hashJson(sections[s]) }));
  return {
    schema: CONTEXT_MODEL_SCHEMA, extractor: { ...CONTEXT_EXTRACTOR }, source_commit: commit, sections,
    architecture_graph: {
      components, component_edges, module_edges: { confirmed, unresolved, external }, unresolved_imports, unresolved_dynamic_calls: dynCalls,
      basis: `${CODE_INDEX_EXTRACTOR.name}@${CODE_INDEX_EXTRACTOR.version}: parse-only; relative imports resolved to bound files; no tsconfig paths, no type information`,
    },
    patterns, manifest,
    limitations: [
      "Symbols, callers and callees: Node/JS/TS only. C# context is syntax-level (endpoints, value declarations, interop); its semantic context is NOT_PERFORMED (Stage 8 sandbox). C++ semantic context is NOT_PERFORMED (Stage 5B).",
      "Facts are structural observations or declarations with evidence; none states intent, correctness or security.",
      "YAML configuration is not parsed (no approved parser): configuration-derived context is incomplete.",
    ],
  };
}

/** Evidence-bearing facts only; NOT_PERFORMED / NEEDS-SPECIFICATION facts are never remembered. */
export function memoryCandidates(model: ContextModel): MemoryCandidate[] {
  const cat: Partial<Record<Section, (typeof MEMORY_CATEGORIES)[number]>> = {
    architecture: "architecture", components: "architecture", patterns: "patterns", "security-model": "security-model",
    "testing-model": "test-fixtures", "coding-standards": "decisions", entrypoints: "known-boundaries",
  };
  const out: MemoryCandidate[] = [];
  for (const [section, facts] of Object.entries(model.sections) as [Section, Fact[]][]) {
    const c = cat[section];
    if (!c) continue;
    for (const f of facts) {
      if (f.basis === "NOT_PERFORMED" || f.basis === "NEEDS-SPECIFICATION") continue;
      const ev = f.evidence.filter((e) => e.sha256 !== null && e.status !== "REFERENCE");
      if (ev.length === 0) continue;
      out.push({ category: c, fact: f.fact, derived_from: f.fact_id, evidence: ev.map((e) => ({ path: e.path, sha256: e.sha256!, line_start: e.line_start, line_end: e.line_end })) });
    }
  }
  return out;
}

/* ---------- changed symbols, callers/callees ---------- */

export interface ChangedFileEntry {
  path: string; status: string; staged: boolean; unstaged: boolean; language: string | null;
  symbols: "CONFIRMED" | "NOT_PERFORMED" | "NOT_APPLICABLE" | "INCONCLUSIVE";
  symbols_reason: string | null;
  provenance: Provenance;
}
export interface ChangedSymbol extends SymbolDef { provenance: Provenance; changed_lines: [number, number][] }

export function changedSymbols(diff: Diff, index: CodeIndex, binding: SourceBinding, commit: string | null, graph: ModuleGraph, pythonPaths?: ReadonlySet<string>): { files: ChangedFileEntry[]; symbols: ChangedSymbol[] } {
  const h = sha(binding);
  const files: ChangedFileEntry[] = [], symbols: ChangedSymbol[] = [];
  const byPath = new Map<string, SymbolDef[]>();
  for (const s of index.symbols) { if (!byPath.has(s.path)) byPath.set(s.path, []); byPath.get(s.path)!.push(s); }
  for (const f of diff.files) {
    const lang = languageOf(f.path, pythonPaths);
    const prov = (st: Provenance["status"]): Provenance => ({ path: f.path, line_start: null, line_end: null, symbol: null, sha256: h.get(f.path) ?? null, source_commit: commit, extractor: { ...CONTEXT_EXTRACTOR }, status: st });
    let sym: ChangedFileEntry["symbols"] = "NOT_APPLICABLE", reason: string | null = "not a source-code file";
    if (lang === "csharp") { sym = "NOT_PERFORMED"; reason = "C# changed-symbol extraction is not implemented: the Stage 5 Roslyn helper reports endpoints, value declarations and interop, not a symbol table"; }
    else if (lang === "cpp") { sym = "NOT_PERFORMED"; reason = "C++ symbol extraction needs Clang AST / CodeQL (Stage 5B)"; }
    else if (lang === "python") { sym = "NOT_PERFORMED"; reason = "Python changed-symbol extraction is not implemented: the Stage 5 Python adapter (cdas_analyze_python) reports syntax structures, not a changed-symbol table"; }
    else if (lang === "typescript" || lang === "javascript") {
      const m = graph.byPath.get(f.path);
      if (f.status === "DELETED") { sym = "NOT_PERFORMED"; reason = "file deleted; its base-revision symbols are not parsed"; }
      else if (!diff.head_matches_checkout) { sym = "NOT_PERFORMED"; reason = "head is not the checked-out commit; the bound working tree is not the head content"; }
      else if (!m) { sym = "INCONCLUSIVE"; reason = "file is not in the parsed module set (symlink or out of scope)"; }
      else if (m.parse_errors > 0) { sym = "INCONCLUSIVE"; reason = `${m.parse_errors} syntax error(s): symbols may be incomplete`; }
      else if (f.changed_ranges === null) { sym = "INCONCLUSIVE"; reason = "no changed line ranges available (binary, quoted path or no hunks)"; }
      else {
        sym = "CONFIRMED"; reason = null;
        for (const s of byPath.get(f.path) ?? []) {
          const hit = f.changed_ranges.filter(([a, b]) => a <= s.line_end && b >= s.line_start);
          if (hit.length) symbols.push({ ...s, changed_lines: hit, provenance: { path: s.path, line_start: s.line_start, line_end: s.line_end, symbol: s.name, sha256: h.get(s.path) ?? null, source_commit: commit, extractor: { ...CODE_INDEX_EXTRACTOR }, status: "CONFIRMED" } });
        }
      }
    }
    files.push({ path: f.path, status: f.status, staged: f.staged, unstaged: f.unstaged, language: lang, symbols: sym, symbols_reason: reason, provenance: prov(sym === "CONFIRMED" ? "CONFIRMED" : sym) });
  }
  symbols.sort((a, b) => byCodeUnit(a.path, b.path) || a.line_start - b.line_start || byCodeUnit(a.symbol_id, b.symbol_id));
  return { files, symbols };
}

export function relations(index: CodeIndex, changed: ChangedSymbol[]): { callers: CallEdge[]; callees: CallEdge[] } {
  const ids = new Set(changed.map((s) => s.symbol_id));
  const callers = index.calls.filter((c) => c.to !== null && ids.has(c.to) && !(c.from !== null && ids.has(c.from)));
  const callees = index.calls.filter((c) => c.from !== null && ids.has(c.from));
  return { callers, callees };
}

export { buildCodeIndex, assess };
export type { MemoryAssessment, MemoryItem };
