import { statSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { z } from "zod";
import { DEFAULT_LIMITS, hashJson, type Limits, logSwallowed } from "@cdas/core";
import { bindingHash, computeBinding, type ScopeSpec, type SourceBinding } from "@cdas/store";
import { isScript, ModuleGraph, parseModule } from "./ast.js";
import { buildCodeIndex, type CallEdge } from "./code-index.js";
import {
  buildContextModel, changedSymbols, CONTEXT_EXTRACTOR, CONTEXT_SCHEMA, ContextModelSchema, memoryCandidates, ProvenanceSchema, relations,
  type ContextModel, type Provenance,
} from "./context.js";
import {
  compilePolicy, DEFAULT_AUTHORITY, DETECTOR_VERSION, DIRECTIVE_FILE_PATH, evaluateDirectives, OPERATOR_REGISTRY_VERSION, pythonPathsOf, SCOPE_REGISTRY_VERSION,
  type DirectiveAuthority, type DirectiveResult, type PolicyCompilation,
} from "./directives.js";
import { computeDiff, DiffSchema, RevisionPairRequiresGitError, validateRequest, type DiffRequest } from "./diff.js";
import { classifyFile } from "./files.js";
import { assess, assertOutsideRepo, deriveItems, loadMemory, saveMemory, type MemoryAssessment } from "./memory.js";
import { PATTERN_CATALOG_VERSION } from "./patterns.js";
import { defaultPolicy, type LoadedPolicy } from "./policy.js";
import type { Inventory } from "./schemas.js";
import { buildInventory, DEFAULT_INVENTORY_SCOPE, prepareInputs, TOOL_ID as INVENTORY_TOOL_ID } from "./inventory.js";
import { byCodeUnit, createReader } from "./source.js";

/**
 * Stage 4b orchestration: bind → inventory → directives → diff → context model → Review Context Envelope.
 * Read-only with respect to the reviewed repository. The only write is the optional CDAS-store memory refresh
 * (`remember: true`), which stores facts CDAS itself derived. Nothing here authorizes a gate.
 */

export const CONTEXT_TOOL_ID = "cdas.repo-intel@stage-4b";

export interface SensorApplicabilityInput {
  sensor_id: string; manifest_hash: string; status: "APPLICABLE" | "NOT_APPLICABLE" | "NOT_PERFORMED"; reasons: string[]; targets: number;
}
export interface RuleRegistryInfo { version: number; rule_ids: readonly string[] }

export interface ContextOptions {
  diff: DiffRequest;
  scope?: ScopeSpec;
  policy?: LoadedPolicy;
  authority?: DirectiveAuthority;
  limits?: Limits;
  /** Registered CDAS sensors with applicability already evaluated against this binding by the caller (Stage 3 engine). */
  sensors?: (binding: SourceBinding) => SensorApplicabilityInput[];
  sensors_hash?: string;
  /** CDAS-owned store directory for verified memory; null = memory not consulted. Must be outside the repository. */
  memory_dir?: string | null;
  /** Derive and persist memory items from this run's deterministic facts (CDAS write; never to the repository). */
  remember?: boolean;
  /** ISO timestamp used only for memory `created`/`last_verified` (not part of the envelope digest). */
  now?: string;
}

const Status = ProvenanceSchema.shape.status;

const ChangedFile = z.object({
  path: z.string(), status: z.string(), staged: z.boolean(), unstaged: z.boolean(), language: z.string().nullable(),
  symbols: z.enum(["CONFIRMED", "NOT_PERFORMED", "NOT_APPLICABLE", "INCONCLUSIVE"]), symbols_reason: z.string().nullable(), provenance: ProvenanceSchema,
});
const Symbol_ = z.object({
  symbol_id: z.string(), path: z.string(), name: z.string(), kind: z.string(), line_start: z.number(), line_end: z.number(),
  exported: z.boolean(), changed_lines: z.array(z.tuple([z.number(), z.number()])), provenance: ProvenanceSchema,
});
const Edge = z.object({
  from: z.string().nullable(), from_path: z.string(), to: z.string().nullable(), to_path: z.string().nullable(), callee: z.string(),
  line: z.number(), status: z.enum(["CONFIRMED", "UNRESOLVED"]), reason: z.string().nullable(), provenance: ProvenanceSchema,
});
const Gap = z.object({ gap_id: z.string(), area: z.string(), status: Status, reason: z.string(), deferred_to: z.string().nullable() });

export const ReviewContextSchema = z.object({
  schema: z.literal(CONTEXT_SCHEMA),
  stage: z.literal("4b"),
  tool: z.string(),
  digest: z.string().regex(/^[0-9a-f]{64}$/),
  source: z.object({
    repo: z.object({ vcs: z.string(), identity: z.string() }),
    base: z.object({ ref: z.string(), commit: z.string() }).nullable(),
    head: z.object({ commit: z.string(), tree: z.string() }).nullable(),
    /** true = positively dirty, false = positively clean (Git state read), null = unknown (no version control). Never inferred. */
    dirty: z.boolean().nullable(),
    subject_hash: z.string(), binding_hash: z.string(),
    components: z.record(z.string(), z.string()),
    scope: z.object({ allow: z.array(z.string()), deny: z.array(z.string()) }),
    files_bound: z.number(),
  }),
  versions: z.object({
    envelope_schema: z.string(), directive_scope_registry: z.number(), operator_registry: z.number(), detector: z.number(),
    pattern_catalog: z.number(), cdas_policy: z.number(), cdas_policy_hash: z.string(), rule_registry: z.number(),
    sensor_registry_hash: z.string().nullable(),
  }),
  diff: DiffSchema,
  changed_files: z.array(ChangedFile),
  changed_symbols: z.array(Symbol_),
  callers: z.array(Edge),
  callees: z.array(Edge),
  changed_interfaces: z.array(z.object({ kind: z.string(), name: z.string(), detail: z.string(), provenance: ProvenanceSchema })),
  relevant_schemas: z.array(z.object({ path: z.string(), kind: z.string(), reason: z.string(), provenance: ProvenanceSchema })),
  relevant_tests: z.array(z.object({ path: z.string(), reason: z.string(), provenance: ProvenanceSchema })),
  inventory_entries: z.object({ endpoints: z.array(z.string()), consumers: z.array(z.string()), value_candidates: z.array(z.string()), spec_requests: z.array(z.string()) }),
  applicable_rules: z.object({
    status: z.enum(["NOT_AVAILABLE", "AVAILABLE"]), rule_ids: z.array(z.string()), registry_version: z.number(),
    corpus_74: z.object({ status: z.literal("NOT_AVAILABLE"), reason: z.string() }),
    note: z.string(),
  }),
  applicable_sensors: z.array(z.object({ sensor_id: z.string(), manifest_hash: z.string(), status: z.string(), reasons: z.array(z.string()), targets: z.number() })),
  declared_constraints: z.object({
    compilation_status: z.enum(["NONE", "COMPILED", "BLOCKED"]),
    compilation_hash: z.string(),
    directives: z.array(z.object({ directive_id: z.string(), operator: z.string(), scope: z.array(z.string()), source: z.object({ path: z.string(), line: z.number(), file_sha256: z.string() }), result: z.object({ status: z.string(), reasons: z.array(z.string()) }) })),
    errors: z.array(z.object({ code: z.string(), path: z.string(), line: z.number().nullable(), message: z.string() })),
    reference_files: z.array(z.object({ path: z.string(), kind: z.string(), sha256: z.string(), scope: z.array(z.string()), scope_note: z.string().nullable(), flagged_prose: z.number(), embedded_directive_blocks: z.number() })),
    needs_specification: z.number(),
    open_spec_requests: z.array(z.string()),
  }),
  existing_patterns: z.object({
    patterns: z.array(z.object({ pattern_id: z.string(), group: z.string(), dominant: z.boolean(), examples: z.number() })),
    drifts: z.array(z.object({ drift_id: z.string(), pattern_id: z.string(), endpoint_id: z.string(), path: z.string(), line: z.number().nullable(), attributes: z.array(z.string()) })),
    basis: z.string(),
  }),
  prior_findings: z.object({ status: z.literal("NOT_AVAILABLE"), reason: z.string() }),
  expected_outcomes: z.object({ status: z.literal("NEEDS-SPECIFICATION"), reason: z.string() }),
  memory: z.object({
    consulted: z.boolean(), written: z.number(),
    items: z.array(z.object({ memory_id: z.string(), category: z.string(), fact: z.string(), status: z.enum(["FRESH", "STALE"]), reasons: z.array(z.string()), verified_against_commit: z.string().nullable() })),
  }),
  repo_context: z.object({ manifest: z.array(z.object({ section: z.string(), facts: z.number(), digest: z.string() })), model_digest: z.string() }),
  known_gaps: z.array(Gap),
  freshness: z.object({
    /** Binding currency only: the envelope describes the bound bytes. It says nothing about a comparison baseline. */
    status: z.literal("CURRENT"),
    /** Whether a revision baseline (a complete Git diff manifest) exists; independent of `status`. AVAILABLE iff diff.status = COMPLETE. */
    baseline: z.discriminatedUnion("status", [
      z.object({ status: z.literal("AVAILABLE"), reason: z.null() }),
      z.object({ status: z.literal("UNAVAILABLE"), reason: z.string().min(1) }),
    ]),
    bound_at: z.object({ subject_hash: z.string(), binding_hash: z.string() }),
    invalidated_by: z.array(z.string()),
  }),
  authority: z.literal("NONE: this envelope does not authorize a gate, waive a finding or convert reference prose into policy"),
}).strict();
export type ReviewContext = z.infer<typeof ReviewContextSchema>;

/* ---------- freshness ---------- */

export interface FreshnessResult { fresh: boolean; reasons: string[] }
/** An envelope is stale as soon as the bound subject, any binding component (policy/rule_set/context/config) or a tool version changes. */
export function assessFreshness(envelope: ReviewContext, current: SourceBinding): FreshnessResult {
  const reasons: string[] = [];
  if (envelope.source.subject_hash !== current.subject_hash) reasons.push("bound source subject changed (files, hashes, base/head or changed-file manifest)");
  for (const [k, v] of Object.entries(current.components)) if (envelope.source.components[k] !== v) reasons.push(`binding component '${k}' changed`);
  if (envelope.source.binding_hash !== bindingHash(current) && reasons.length === 0) reasons.push("binding identity changed (scope, limits, environment or tool versions)");
  return { fresh: reasons.length === 0, reasons };
}

/* ---------- build ---------- */

const prov = (path: string, h: Map<string, string>, commit: string | null, status: Provenance["status"], range: [number, number] | null = null, symbol: string | null = null): Provenance =>
  ({ path, line_start: range?.[0] ?? null, line_end: range?.[1] ?? null, symbol, sha256: h.get(path) ?? null, source_commit: commit, extractor: { ...CONTEXT_EXTRACTOR }, status });

export interface ContextResult { envelope: ReviewContext; model: ContextModel; binding: SourceBinding; inventory: Inventory; policy: PolicyCompilation; directive_results: DirectiveResult[] }

export function runContext(root: string, opts: ContextOptions): ContextResult {
  validateRequest(opts.diff);
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const policy = opts.policy ?? defaultPolicy();
  const authority = opts.authority ?? DEFAULT_AUTHORITY;
  const scope = opts.scope ?? DEFAULT_INVENTORY_SCOPE;
  if (opts.memory_dir) assertOutsideRepo(opts.memory_dir, root);
  const prepared = prepareInputs(root, limits, policy);
  // Everything that can change what the context says is bound: if any of it differs, `components.context` differs.
  const contextConfig = hashJson({
    tool: CONTEXT_TOOL_ID, inventory_tool: INVENTORY_TOOL_ID, diff: opts.diff, scope_registry: SCOPE_REGISTRY_VERSION, operator_registry: OPERATOR_REGISTRY_VERSION,
    detector: DETECTOR_VERSION, patterns: PATTERN_CATALOG_VERSION, authority: hashJson(authority), sensors: opts.sensors_hash ?? null, envelope_schema: CONTEXT_SCHEMA,
  });
  const binding = computeBinding({
    root, scope, limits, env: {},
    components: { rule_set: prepared.rule_set_component, policy: prepared.policy_component, context: contextConfig, config: hashJson({ tool: CONTEXT_TOOL_ID }) },
    tools: [{ name: "cdas.repo-intel", version: CONTEXT_TOOL_ID }, { name: "typescript", version: ts.version }],
  });
  // F3: a revision pair is a Git concept. Refuse (typed, stable code) before any inventory work; working_tree is unaffected.
  if (opts.diff.mode === "revision_pair" && binding.repo.vcs !== "git") throw new RevisionPairRequiresGitError(opts.diff.base, opts.diff.head);
  const inventory = buildInventory(root, binding, prepared);
  const reader = createReader(root, binding);
  const hashes = new Map(binding.files.map((f) => [f.path, f.sha256]));

  /* parse modules once (parse-only) */
  const modules = reader.files.filter(isScript).map((p) => {
    const t = reader.read(p);
    return t === null ? null : parseModule(p, t, classifyFile(p).test_evidence);
  }).filter((m): m is NonNullable<typeof m> => m !== null);
  const graph = new ModuleGraph(modules);
  const index = buildCodeIndex(graph);
  const commit = binding.head?.commit ?? null;

  /* directive compilation: only .cdas/policy-directives.json can compile; instruction files are reference */
  const compiled = compilePolicy({ files: reader.files, read: (p) => reader.read(p), sha256: (p) => hashes.get(p) ?? null }, { policy, authority });
  const directive_results = evaluateDirectives(compiled, inventory, authority);

  /* diff */
  const gitOk = binding.repo.vcs === "git" && binding.head !== null;
  const diff = computeDiff(root, opts.diff, scope, {
    gitAvailable: gitOk,
    // A file over the source-file size bound (a model, library or data blob) has no meaningful line count and is never turned into one string.
    countLines: (p) => {
      if (!hashes.has(p)) return null;
      try { if (statSync(join(root, p)).size > limits.maxFileBytes) return null; } catch (e) { logSwallowed("envelope.run_context_failed", e, {}, "INFO"); return null; }
      const t = reader.read(p);
      return t === null ? null : t.split("\n").length - (t.endsWith("\n") ? 1 : 0);
    },
    gitSkipped: binding.env.git_skipped,
  });

  // The full model is returned beside the envelope (which embeds only its manifest + digest): validate it at runtime too.
  const model = ContextModelSchema.parse(buildContextModel({ binding, inventory, graph, policy: compiled, commit }, index)) as ContextModel;
  const changed = changedSymbols(diff, index, binding, commit, graph, pythonPathsOf(inventory.analyses));
  const rel = relations(index, changed.symbols);
  const toEdge = (e: CallEdge): ReviewContext["callers"][number] => ({ ...e, provenance: prov(e.from_path, hashes, commit, e.status === "CONFIRMED" ? "CONFIRMED" : "UNRESOLVED", [e.line, e.line], e.from) });

  const changedPaths = new Set(diff.files.map((f) => f.path));

  /* interfaces: exported changed symbols, endpoints/consumers registered in changed files, changed contracts */
  const interfaces: ReviewContext["changed_interfaces"] = [];
  for (const s of changed.symbols.filter((x) => x.exported))
    interfaces.push({ kind: "exported-symbol", name: s.symbol_id, detail: `${s.kind} exported from ${s.path}`, provenance: s.provenance });
  const eps = inventory.endpoints.filter((e) => changedPaths.has(e.registration.path) || (e.handler.location && changedPaths.has(e.handler.location.path)));
  for (const e of eps) interfaces.push({ kind: "endpoint", name: `${e.method ?? "*"} ${e.path ?? "(dynamic)"}`, detail: `${e.framework} ${e.kind} (${e.origin}, ${e.status})`, provenance: prov(e.registration.path, hashes, commit, e.status === "CLASSIFIED" ? "CONFIRMED" : "INCONCLUSIVE", e.registration.line ? [e.registration.line, e.registration.line] : null, e.registration.symbol) });
  const cons = inventory.consumers.filter((c) => changedPaths.has(c.registration.path));
  for (const c of cons) interfaces.push({ kind: "consumer", name: c.source ?? "(dynamic)", detail: `${c.framework} consumer (${c.origin}, ${c.status})`, provenance: prov(c.registration.path, hashes, commit, c.status === "CLASSIFIED" ? "CONFIRMED" : "INCONCLUSIVE", c.registration.line ? [c.registration.line, c.registration.line] : null) });
  interfaces.sort((a, b) => byCodeUnit(a.kind, b.kind) || byCodeUnit(a.name, b.name));

  /* schemas: contracts that changed, or that document a changed endpoint */
  const schemas: ReviewContext["relevant_schemas"] = [];
  const docBy = new Set(eps.flatMap((e) => e.documented_by.map((d) => d.split("#")[0]!)));
  for (const c of inventory.inventory.contracts) {
    const why = changedPaths.has(c.path) ? "contract file changed" : docBy.has(c.path) ? "documents an endpoint registered in a changed file" : null;
    if (why) schemas.push({ path: c.path, kind: c.kind, reason: why, provenance: prov(c.path, hashes, commit, c.status === "PARSED" ? "CONFIRMED" : "INCONCLUSIVE") });
  }
  schemas.sort((a, b) => byCodeUnit(a.path, b.path));

  /* tests: changed tests, tests that import a changed module, endpoint test references */
  const testPaths = new Set(inventory.inventory.tests.map((t) => t.path));
  const tests = new Map<string, string>();
  for (const t of testPaths) if (changedPaths.has(t)) tests.set(t, "test file changed");
  for (const e of index.imports) if (e.to_path && changedPaths.has(e.to_path) && testPaths.has(e.from_path) && !tests.has(e.from_path)) tests.set(e.from_path, `imports changed module ${e.to_path}`);
  for (const e of eps) for (const r of e.test_refs) if (!tests.has(r.path)) tests.set(r.path, `references changed endpoint ${e.method ?? "*"} ${e.path ?? ""}`.trim());
  const relevant_tests = [...tests.entries()].sort((a, b) => byCodeUnit(a[0], b[0])).map(([path, reason]) => ({ path, reason, provenance: prov(path, hashes, commit, "CONFIRMED") }));

  /* values in changed files */
  const candIds = inventory.values.candidates.filter((c) => changedPaths.has(c.location.path)).map((c) => c.candidate_id).sort(byCodeUnit);
  const reqIds = inventory.values.spec_requests.filter((r) => r.candidate_id !== null && candIds.includes(r.candidate_id)).map((r) => r.request.request_id).sort(byCodeUnit);

  /* patterns relevant to changed files */
  const groups = new Set(model.patterns.patterns.filter((p) => p.examples.some((x) => changedPaths.has(x.path))).map((p) => p.group));
  const patterns = model.patterns.patterns.filter((p) => groups.has(p.group) || changedPaths.has(p.group));
  const drifts = model.patterns.drifts.filter((d) => changedPaths.has(d.path) || groups.has(d.group));

  /* sensors */
  const sensors = (opts.sensors ? opts.sensors(binding) : []).slice().sort((a, b) => byCodeUnit(a.sensor_id, b.sensor_id));

  /* memory */
  let memItems: MemoryAssessment[] = [];
  let written = 0;
  if (opts.memory_dir) {
    const repoId = `${binding.repo.vcs}:${binding.repo.identity}`;
    if (opts.remember) {
      const derived = deriveItems(memoryCandidates(model), commit, opts.now ?? new Date(0).toISOString());
      written = saveMemory(opts.memory_dir, root, repoId, derived).items.length;
    }
    const m = loadMemory(opts.memory_dir, repoId);
    memItems = m ? assess(m.items, hashes) : [];
  }

  /* gaps: everything not established is stated, never implied */
  const gaps: z.infer<typeof Gap>[] = [];
  const gap = (area: string, status: z.infer<typeof Status>, reason: string, deferred_to: string | null = null): void => {
    gaps.push({ gap_id: `GAP-${hashJson({ area, reason }).slice(0, 12)}`, area, status, reason, deferred_to });
  };
  if (diff.status !== "COMPLETE") gap("diff.manifest", diff.status === "UNAVAILABLE" ? "NOT_PERFORMED" : "INCONCLUSIVE", diff.blockers.join("; ") || "changed-file manifest incomplete");
  else if (diff.blockers.length) gap("diff.symbols", "NOT_PERFORMED", diff.blockers.join("; "));
  if (binding.dirty === null) gap("source.dirty", "NOT_PERFORMED", "working-tree dirty state is unknown: the directory is not a Git work tree, so uncommitted changes cannot be distinguished from a baseline; it is not reported as clean");
  if (binding.dirty === true && opts.diff.mode === "revision_pair") gap("source.dirty", "INCONCLUSIVE", "working tree has uncommitted changes while a revision pair was requested; file content read for context is the working tree, not the head commit");
  for (const f of changed.files.filter((x) => x.symbols === "NOT_PERFORMED" || x.symbols === "INCONCLUSIVE")) gap(`symbols:${f.path}`, f.symbols, f.symbols_reason ?? "", f.language === "cpp" ? "Stage 5B" : f.language === "python" ? "Python semantic/data-flow adapter" : null);
  gap("rules.corpus_74", "NOT_AVAILABLE", "the 74-rule corpus is not located; CDAS rule registry is empty, so no rule is claimed applicable");
  gap("expected_outcomes", "NEEDS-SPECIFICATION", "no explicit expected-outcome contract is bound; expected behavior is not verified");
  gap("prior_findings", "NOT_AVAILABLE", "no findings store is wired into context in Stage 4b");
  gap("dataflow", "NOT_PERFORMED", "dataflow / attack graph analysis", "Stage 6");
  gap("csharp", "NOT_PERFORMED", "C#/ASP.NET semantic context (type binding, call graph, architecture graph): the syntax-level inventory exists, the semantic model needs project restore/build", "Stage 8");
  gap("cpp", "NOT_PERFORMED", "C/C++ semantic context", "Stage 5B");
  if (pythonPathsOf(inventory.analyses).size) gap("python", "NOT_PERFORMED", "Python semantic context (import resolution, call graph, framework routes, data flow): only syntax/structure is available, from cdas_analyze_python", "Python semantic/data-flow adapter");
  gap("config.yaml", "NOT_PERFORMED", "YAML configuration is not parsed (no approved parser)");
  gap("call_graph", "INCONCLUSIVE", "callers/callees are name+relative-import based; property-access and dynamic calls are not resolved, so the lists are not complete");
  if (compiled.status === "BLOCKED") gap("policy", "INCONCLUSIVE", `directive compilation is BLOCKED (${compiled.errors.length} error(s)); no repository directive is applied`);
  if (compiled.needs_specification.length) gap("policy.prose", "NEEDS-SPECIFICATION", `${compiled.needs_specification.length} normative-looking prose line(s) in reference files were flagged and not interpreted`);
  for (const a of inventory.analyses.filter((x) => x.status === "NOT_PERFORMED" || x.status === "INCONCLUSIVE").slice(0, 100))
    gap(`inventory:${a.analysis_id}`, a.status === "NOT_PERFORMED" ? "NOT_PERFORMED" : "INCONCLUSIVE", a.reason, a.deferred_to);

  const dirResults = new Map(directive_results.map((r) => [r.directive_id, r]));
  const body = {
    schema: CONTEXT_SCHEMA, stage: "4b" as const, tool: CONTEXT_TOOL_ID,
    source: {
      repo: { vcs: binding.repo.vcs, identity: binding.repo.identity },
      base: binding.base ? { ref: binding.base.ref, commit: binding.base.commit } : null,
      head: binding.head, dirty: binding.dirty,
      subject_hash: binding.subject_hash, binding_hash: bindingHash(binding), components: { ...binding.components },
      scope: { allow: [...binding.scope.allow], deny: [...binding.scope.deny] }, files_bound: binding.files.length,
    },
    versions: {
      envelope_schema: CONTEXT_SCHEMA, directive_scope_registry: SCOPE_REGISTRY_VERSION, operator_registry: OPERATOR_REGISTRY_VERSION, detector: DETECTOR_VERSION,
      pattern_catalog: PATTERN_CATALOG_VERSION, cdas_policy: policy.policy.policy_version, cdas_policy_hash: policy.hash, rule_registry: authority.rules.version,
      sensor_registry_hash: opts.sensors_hash ?? null,
    },
    diff,
    changed_files: changed.files,
    changed_symbols: changed.symbols,
    callers: rel.callers.map(toEdge),
    callees: rel.callees.map(toEdge),
    changed_interfaces: interfaces,
    relevant_schemas: schemas,
    relevant_tests,
    inventory_entries: { endpoints: eps.map((e) => e.endpoint_id).sort(byCodeUnit), consumers: cons.map((c) => c.consumer_id).sort(byCodeUnit), value_candidates: candIds, spec_requests: reqIds },
    applicable_rules: {
      status: authority.rules.rule_ids.length ? "AVAILABLE" as const : "NOT_AVAILABLE" as const,
      rule_ids: [...authority.rules.rule_ids].sort(byCodeUnit), registry_version: authority.rules.version,
      corpus_74: { status: "NOT_AVAILABLE" as const, reason: "the 74-rule corpus has not been located; CDAS owns its rule corpus (see project decisions)" },
      note: "only rules registered in CDAS policy are listed; a path-scope miss never makes a mandatory CDAS rule inapplicable",
    },
    applicable_sensors: sensors.map((s) => ({ sensor_id: s.sensor_id, manifest_hash: s.manifest_hash, status: s.status, reasons: s.reasons, targets: s.targets })),
    declared_constraints: {
      compilation_status: compiled.status, compilation_hash: compiled.compilation_hash,
      directives: compiled.directives.map((d) => {
        const r = dirResults.get(d.directive_id);
        return { directive_id: d.directive_id, operator: d.operator, scope: d.effective_scope.patterns, source: { path: d.source.path, line: d.source.line, file_sha256: d.source.file_sha256 }, result: { status: r?.status ?? "NOT_PERFORMED", reasons: r?.reasons ?? [] } };
      }),
      errors: compiled.errors.map((e) => ({ code: e.code, path: e.path, line: e.line, message: e.message })),
      reference_files: compiled.files.filter((f) => f.path !== DIRECTIVE_FILE_PATH).map((f) => ({ path: f.path, kind: f.kind, sha256: f.sha256, scope: f.scope.patterns, scope_note: f.scope.error, flagged_prose: f.normative_prose, embedded_directive_blocks: f.embedded_directive_blocks.length })),
      needs_specification: compiled.needs_specification.length,
      open_spec_requests: compiled.spec_requests.map((s) => s.request_id).sort(byCodeUnit),
    },
    existing_patterns: {
      patterns: patterns.map((p) => ({ pattern_id: p.pattern_id, group: p.group, dominant: p.dominant, examples: p.examples.length })),
      drifts: drifts.map((d) => ({ drift_id: d.drift_id, pattern_id: d.pattern_id, endpoint_id: d.endpoint_id, path: d.path, line: d.line, attributes: d.differences.map((x) => x.attribute) })),
      basis: model.patterns.basis,
    },
    prior_findings: { status: "NOT_AVAILABLE" as const, reason: "no findings store is wired into context in Stage 4b; prior findings are not claimed absent" },
    expected_outcomes: { status: "NEEDS-SPECIFICATION" as const, reason: "expected outcomes are never inferred from code or prose; an explicit schema-valid contract (Stage 7) is required" },
    memory: {
      consulted: opts.memory_dir !== null && opts.memory_dir !== undefined, written,
      items: memItems.map((m) => ({ memory_id: m.item.memory_id, category: m.item.category, fact: m.item.fact, status: m.status, reasons: m.reasons, verified_against_commit: m.item.verified_against_commit })),
    },
    repo_context: { manifest: model.manifest, model_digest: hashJson(model) },
    known_gaps: gaps.sort((a, b) => byCodeUnit(a.area, b.area) || byCodeUnit(a.gap_id, b.gap_id)),
    freshness: {
      status: "CURRENT" as const,
      baseline: diff.status === "COMPLETE" ? { status: "AVAILABLE" as const, reason: null }
        : { status: "UNAVAILABLE" as const, reason: diff.blockers.join("; ") || `changed-file manifest ${diff.status.toLowerCase()}` },
      bound_at: { subject_hash: binding.subject_hash, binding_hash: bindingHash(binding) },
      invalidated_by: ["any bound file content or changed-file manifest", "CDAS policy, rule set, lexicon or directive file", "scope, limits, tool versions or context configuration"],
    },
    authority: "NONE: this envelope does not authorize a gate, waive a finding or convert reference prose into policy" as const,
  };
  const envelope = ReviewContextSchema.parse({ ...body, digest: hashJson(body) });
  return { envelope, model, binding, inventory, policy: compiled, directive_results };
}
