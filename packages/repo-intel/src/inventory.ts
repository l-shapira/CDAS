import { existsSync, lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { DEFAULT_LIMITS, enforceLimit, hashJson, sha256Hex, type Limits, logSwallowed } from "@cdas/core";
import { bindingHash, computeBinding, snapshotDeps, type ScopeSpec, type SourceBinding } from "@cdas/store";
import { isScript, ModuleGraph, parseModule, type Module } from "./ast.js";
import { CATALOG_VERSION, catalogHash, FRAMEWORKS } from "./catalog.js";
import { inventoryNode } from "./endpoints.js";
import { blockForSelectors, ENVELOPE_FILE_PATH, loadEnvelopes, type ReferenceResolver } from "./envelopes.js";
import { attributeHeaders, type HeaderReport } from "./cheaders.js";
import { adaptCsharp, csharpUnavailable, evaluateCsharpRules, extractCsharp, helperComponent, type CsharpFacts, type CsharpInventory } from "./csharp.js";
import { DEFAULT_TYPE_POLICY } from "./directives.js";
import { classifyFile, refineByContent, FILE_CLASSIFIER_VERSION, BUILD_FORMATS, type ClassifiedFile } from "./files.js";
import { DEFAULT_LEXICON, effectiveLexicon, LEXICON_EXTENSION_PATH, type EffectiveLexicon } from "./lexicon.js";
import {
  dockerfileFacts, notParsed, parseBindingGyp, parseCMake, parseCMakePresets, parseCompileCommands, parseConanTxt, parseCsproj,
  parseGraphqlSdl, parseOpenApi, parsePackageJson, parseRequirementsTxt, parseProto, parseSln, parseVcpkg, parseVcxproj, type CompileEntry, type ContractDoc, type ProjectRecord,
} from "./metadata.js";
import { defaultPolicy, type LoadedPolicy } from "./policy.js";
import { INVENTORY_SCHEMA, InventorySchema, type Analysis, type Counts, type Endpoint, type Inventory } from "./schemas.js";
import { assertBound, byCodeUnit, createReader, REPO_INTEL_TOOL, type SourceReader } from "./source.js";
import { inventoryValues } from "./values.js";
import { annotateWebhooks, collectReferences, normalizeTemplate, pathMatches } from "./webhooks.js";

/**
 * Stage 4a orchestration. Inputs that shape the policy (`.cdas/envelopes.json`, `.cdas/lexicon.json`, CDAS policy)
 * are read first, hashed into `components.policy`, and then proven to be the bound bytes. Everything is then read
 * through the binding-verified reader. No repository code is built, executed, restored, installed or imported.
 */

export const TOOL_ID = "cdas.repo-intel@stage-5";
/** A script over this size, or scripts past this total, are listed in an analysis note instead of parsed (memory). */
const SCRIPT_PARSE_FILE_BYTES = 1024 * 1024;
const SCRIPT_PARSE_TOTAL_BYTES = 12 * 1024 * 1024;
const CPP_SRC =/\.(cpp|cc|cxx|c\+\+|cp|ixx|cppm)$/i;
const CPP_HDR = /\.(hpp|hh|hxx|h\+\+|ipp|tpp|inl)$/i;

export interface PreparedInputs {
  policy: LoadedPolicy;
  lexicon: EffectiveLexicon;
  envelopes: { text: string | null; bytes: Buffer | null };
  lexiconFile: { text: string | null; bytes: Buffer | null };
  /** Bind this as `components.policy` (CDAS policy + effective lexicon + raw declaration bytes). */
  policy_component: string;
  /** Bind this as `components.rule_set` (catalog + default lexicon + parser version). */
  rule_set_component: string;
}

function readDeclarationFile(root: string, rel: string, limits: Limits): { text: string | null; bytes: Buffer | null } {
  const abs = join(root, rel);
  if (!existsSync(abs)) return { text: null, bytes: null };
  const st = lstatSync(abs);
  if (!st.isFile()) throw new Error(`${rel} exists but is not a regular file (symlinks are not followed)`);
  enforceLimit(limits, "maxFileBytes", st.size, rel);
  const bytes = readFileSync(abs);
  const t = bytes.toString("utf8");
  return { text: t.charCodeAt(0) === 0xfeff ? t.slice(1) : t, bytes };
}

export function prepareInputs(root: string, limits: Limits, policy: LoadedPolicy = defaultPolicy()): PreparedInputs {
  const envelopes = readDeclarationFile(root, ENVELOPE_FILE_PATH, limits);
  const lexiconFile = readDeclarationFile(root, LEXICON_EXTENSION_PATH, limits);
  const lexicon = effectiveLexicon(lexiconFile.text);
  return {
    policy, lexicon, envelopes, lexiconFile,
    policy_component: hashJson({ cdas_policy: policy.hash, lexicon: lexicon.hash, envelopes: envelopes.bytes ? sha256Hex(envelopes.bytes) : null, lexicon_extension: lexiconFile.bytes ? sha256Hex(lexiconFile.bytes) : null }),
    rule_set_component: hashJson({ catalog: catalogHash(), file_classifier: FILE_CLASSIFIER_VERSION, lexicon_default: hashJson(DEFAULT_LEXICON), parser: `typescript@${ts.version}`, csharp_helper: helperComponent(), tool: TOOL_ID }),
  };
}

/** JSON-pointer existence check inside a bound JSON file. */
function pointerResolver(reader: SourceReader): ReferenceResolver {
  return (path, pointer) => {
    if (!reader.has(path)) return `${path} is not a bound file in scope`;
    if (pointer === null) return null;
    if (!/\.json$/i.test(path)) return `${path}: JSON pointers resolve only into JSON files`;
    let v: unknown;
    try { v = JSON.parse(reader.read(path) ?? "null"); } catch (e) { logSwallowed("inventory.pointer_resolver_failed", e, {}, "INFO");  return `${path} is not valid JSON`; }
    for (const raw of pointer.split("/").slice(1)) {
      const k = raw.replace(/~1/g, "/").replace(/~0/g, "~");
      if (v === null || typeof v !== "object" || !Object.prototype.hasOwnProperty.call(v, k)) return `${pointer} not found in ${path}`;
      v = (v as Record<string, unknown>)[k];
    }
    return null;
  };
}

const zero = (): Counts => ({ discovered: 0, documented: 0, classified: 0, statically_analyzed: 0, test_referenced: 0, runtime_tested: 0, not_performed: 0, inconclusive: 0, documented_only: 0 });

/** Intermediate results of one inventory run, for analyses that build on it (Stage 6 dataflow). Read-only use. */
export interface InventoryCapture {
  graph: ModuleGraph;
  node: ReturnType<typeof inventoryNode>;
  values: ReturnType<typeof inventoryValues>;
  envelopes: ReturnType<typeof loadEnvelopes>;
  lexicon: EffectiveLexicon;
  policy: LoadedPolicy;
  files: ClassifiedFile[];
  /** Binding-verified read of a bound, in-scope file (UTF-8 text; null for a symlink). Stage 5B reads C++ sources through it. */
  read: (path: string) => string | null;
  /** Stage 9c: the C# helper facts (null when the helper did not run) and why it did not run (null when it ran or no C# is in scope). */
  csharp_facts: CsharpFacts | null;
  csharp_unavailable: string | null;
}

export function buildInventory(root: string, binding: SourceBinding, prepared: PreparedInputs, capture?: (c: InventoryCapture) => void): Inventory {
  if (!binding.scope.tools.includes(REPO_INTEL_TOOL)) throw new Error(`scope tool allowlist must include '${REPO_INTEL_TOOL}'`);
  if (binding.components.policy !== prepared.policy_component || binding.components.rule_set !== prepared.rule_set_component)
    throw new Error("binding components do not match the prepared inventory inputs (policy/rule_set)");
  assertBound(binding, ENVELOPE_FILE_PATH, prepared.envelopes.bytes);
  assertBound(binding, LEXICON_EXTENSION_PATH, prepared.lexiconFile.bytes);
  const reader = createReader(root, binding);
  const files = reader.files.map(classifyFile).map((f) => (f.language === null && !/\.[^/.]+$/.test(f.path) ? refineByContent(f, reader.head(f.path, 256)) : f));
  const analyses: Analysis[] = [];
  const A = (analysis_id: string, status: Analysis["status"], reason: string, units: string[], deferred_to: string | null = null): void => {
    analyses.push({ analysis_id, status, reason, units: [...new Set(units)].sort(byCodeUnit), deferred_to });
  };
  const read = (p: string): string | null => reader.read(p);

  /* ---------- Python discovery (Stage 4a is read-only inventory; syntax analysis is a separate Stage 5 adapter) ---------- */
  const pythonFiles = files.filter((f) => f.language === "python").map((f) => f.path);
  if (pythonFiles.length) A("python.source-analysis", "NOT_PERFORMED", "Stage 4a inventories Python files but does not invoke the separate Stage 5 syntax adapter; framework, semantic, application-surface, and data-flow coverage is not established", pythonFiles, "Stage 5 Python adapter / Stage 6 dataflow");

  /* ---------- project / build metadata (data only) ---------- */
  const projects: ProjectRecord[] = [];
  const compileDbs: { path: string; files: string[]; entries: CompileEntry[] }[] = [];
  const vcxTexts: { path: string; text: string }[] = [], cmakeTexts: { path: string; text: string }[] = [];
  for (const f of files) {
    if (!f.format) continue;
    const fmt = BUILD_FORMATS.find((b) => b.format === f.format);
    if (!fmt) continue;
    if (!fmt.parsed) { projects.push(notParsed(f.path, f.format, fmt.language)); continue; }
    const text = read(f.path);
    if (text === null) { projects.push({ ...notParsed(f.path, f.format, fmt.language), status: "INCONCLUSIVE", reasons: ["symlink: not followed"] }); continue; }
    switch (f.format) {
      case "package.json": projects.push(parsePackageJson(f.path, text)); break;
      case "requirements-txt": projects.push(parseRequirementsTxt(f.path, text)); break;
      case "msbuild-csproj": projects.push(parseCsproj(f.path, text)); break;
      case "sln": projects.push(parseSln(f.path, text)); break;
      case "cmake": projects.push(parseCMake(f.path, text)); cmakeTexts.push({ path: f.path, text }); break;
      case "cmake-presets": projects.push(parseCMakePresets(f.path, text)); break;
      case "compile-commands": { const db = parseCompileCommands(f.path, text); projects.push(db.record); compileDbs.push({ path: f.path, files: db.files, entries: db.entries }); break; }
      case "msbuild-vcxproj": projects.push(parseVcxproj(f.path, text)); vcxTexts.push({ path: f.path, text }); break;
      case "vcpkg": projects.push(parseVcpkg(f.path, text)); break;
      case "conan-txt": projects.push(parseConanTxt(f.path, text)); break;
      case "node-gyp": projects.push(parseBindingGyp(f.path, text)); break;
      default: projects.push(notParsed(f.path, f.format, fmt.language));
    }
  }
  projects.sort((a, b) => byCodeUnit(a.path, b.path));
  const unparsed = projects.filter((p) => p.status === "NOT_PERFORMED");
  if (unparsed.length) A("metadata.unparsed-formats", "NOT_PERFORMED", `build/project formats without a Stage 4a data reader: ${[...new Set(unparsed.map((p) => p.format))].sort().join(", ")} (never executed to learn their contents)`, unparsed.map((p) => p.path));
  const bad = projects.filter((p) => p.status === "INCONCLUSIVE");
  if (bad.length) A("metadata.unreadable", "INCONCLUSIVE", "project/build metadata that could not be read as data (malformed or unrecognized)", bad.map((p) => `${p.path}: ${p.reasons.join("; ")}`));
  const partial = projects.filter((p) => p.status === "PARTIAL");
  if (partial.length) A("metadata.partial", "PARTIAL", "project/build metadata read as data with constructs that were not evaluated (conditions, imports, procedural CMake, variables)", partial.map((p) => `${p.path}: ${p.reasons.join("; ")}`));

  /* ---------- API contracts ---------- */
  const contracts: ContractDoc[] = [];
  for (const f of files) {
    if (f.roles.includes("openapi-candidate")) { const t = read(f.path); const d = t === null ? null : parseOpenApi(f.path, t); if (d) contracts.push(d); }
    if (f.language === "protobuf") { const t = read(f.path); if (t !== null) contracts.push(parseProto(f.path, t)); }
    if (f.language === "graphql") { const t = read(f.path); if (t !== null) contracts.push(parseGraphqlSdl(f.path, t)); }
  }
  const yamlOas = contracts.filter((c) => c.kind === "openapi" && c.status === "NOT_PERFORMED");
  if (yamlOas.length) A("contracts.openapi-yaml", "NOT_PERFORMED", "YAML OpenAPI documents detected; operations not extracted (no approved YAML parser dependency): documented-endpoint coverage is incomplete", yamlOas.map((c) => c.path));
  // Every other YAML file is NOT_PERFORMED too, grouped by what it can affect (no approved YAML parser exists).
  const oasPaths = new Set(yamlOas.map((c) => c.path));
  const yaml = files.filter((f) => /\.ya?ml$/i.test(f.path) && !oasPaths.has(f.path));
  const yamlCi = yaml.filter((f) => f.roles.includes("ci")).map((f) => f.path);
  const yamlLocks = yaml.filter((f) => f.roles.includes("lockfile")).map((f) => f.path);
  const yamlOther = yaml.filter((f) => !f.roles.includes("ci") && !f.roles.includes("lockfile")).map((f) => f.path);
  if (yamlCi.length) A("config.ci-yaml", "NOT_PERFORMED", "CI pipeline YAML not parsed (no approved YAML parser dependency): jobs, triggers, permissions, secrets use and deploy steps are not inventoried; configuration coverage is incomplete", yamlCi);
  if (yamlOther.length) A("config.yaml", "NOT_PERFORMED", "YAML not parsed (no approved YAML parser dependency). Compose, Kubernetes, serverless, API-gateway and application configuration can declare routes, ports, ingress, functions, handlers and settings, so endpoint and configuration coverage are incomplete while these files are unparsed (their units count toward endpoint not_performed). Unrecognized YAML is included here rather than assumed harmless", yamlOther);
  if (yamlLocks.length) A("deps.yaml-lockfiles", "NOT_PERFORMED", "YAML lockfiles not parsed (no approved YAML parser dependency): resolved dependency versions are not inventoried from them (supply-chain analysis: Stage 11)", yamlLocks, "Stage 11");

  /* ---------- Node/JS/TS ---------- */
  const modules: Module[] = [];
  // Every parsed script is kept in memory as a syntax tree (about 40 times its size). Past a budget, the largest scripts
  // (usually minified bundles) are left unparsed and named in a plain note, so a big folder never runs the process out of memory.
  const scriptSize = new Map<string, number>();
  for (const f of files) if (isScript(f.path)) { try { scriptSize.set(f.path, lstatSync(join(root, f.path)).size); } catch (e) { logSwallowed("inventory.read_failed", e, {}, "INFO");  scriptSize.set(f.path, 0); } }
  const skippedScripts = new Set<string>();
  let parsedBytes = 0;
  for (const p of [...scriptSize.keys()].sort((a, b) => (scriptSize.get(a)! - scriptSize.get(b)!) || byCodeUnit(a, b))) {
    const size = scriptSize.get(p)!;
    if (size > SCRIPT_PARSE_FILE_BYTES || parsedBytes + size > SCRIPT_PARSE_TOTAL_BYTES) skippedScripts.add(p); else parsedBytes += size;
  }
  if (skippedScripts.size) A("node.parse-budget", "NOT_PERFORMED", `${skippedScripts.size} script file(s) were not parsed because they are larger than ${SCRIPT_PARSE_FILE_BYTES / 1048576} MB or the scripts together passed ${SCRIPT_PARSE_TOTAL_BYTES / 1048576} MB, and parsing them all would run out of memory. They were not read for endpoints, data flow or other syntax findings; a minified bundle or downloaded library is the usual cause`, [...skippedScripts]);
  for (const f of files) {
    if (!isScript(f.path) || skippedScripts.has(f.path)) continue;
    const t = read(f.path);
    if (t === null) { A("node.symlinks", "INCONCLUSIVE", "script symlinks are not followed", [f.path]); continue; }
    modules.push(parseModule(f.path, t, f.test_evidence));
  }
  const graph = new ModuleGraph(modules);
  const node = inventoryNode(graph);
  analyses.push(...node.analyses);
  annotateWebhooks(node.endpoints, node.consumers, node.scan, graph);
  const refs = collectReferences(graph);

  /* ---------- C# (Stage 5): syntax-only Roslyn facts from the CDAS-owned helper; no repository code runs ---------- */
  const csFiles = files.filter((f) => f.language === "csharp").map((f) => f.path);
  const razorFiles = files.filter((f) => f.language === "csharp-razor").map((f) => f.path);
  const csProjects = projects.filter((p) => p.language === "csharp");
  let cs: ReturnType<typeof adaptCsharp> | null = null;
  let csFacts: CsharpFacts | null = null;
  let csUnavailable: string | null = null;
  if (csFiles.length) {
    const sources: { path: string; text: string }[] = [];
    const skipped: string[] = [];
    for (const p of csFiles) { const t = read(p); if (t === null) skipped.push(p); else sources.push({ path: p, text: t }); }
    if (skipped.length) A("csharp.symlinks", "INCONCLUSIVE", "C# symlinks are not followed", skipped);
    if (sources.length === 0) csUnavailable = "no readable C# source file (all are symlinks)";
    else {
      const r = extractCsharp(sources);
      if (r.ok) { csFacts = r.facts; cs = adaptCsharp(r.facts, r.identity, files); analyses.push(...cs.analyses); }
      else csUnavailable = r.reason;
    }
  } else if (csProjects.length) csUnavailable = "no .cs source file is bound in scope although C# project files are present";
  if (csUnavailable !== null) analyses.push(...csharpUnavailable([...csProjects.map((p) => p.path), ...csFiles], csUnavailable));
  const unsupportedCs = csProjects.flatMap((p) => p.frameworks.filter((f) => FRAMEWORKS.find((x) => x.id === f && x.language === "csharp")?.adapter === "UNSUPPORTED").map((f) => `${p.path}: ${f}`));
  if (unsupportedCs.length) A("csharp.frameworks.unsupported", "INCONCLUSIVE", "C# frameworks recognized from project metadata that CDAS has no adapter for (GraphQL operations and message consumers are not enumerated): their endpoint and consumer coverage is unknown", unsupportedCs);
  if (razorFiles.length) A("csharp.razor", "NOT_PERFORMED", "Razor markup (.cshtml/.razor) is not C# source and is not parsed: Razor Pages and Blazor routes (@page), model bindings and embedded C# are not inventoried", razorFiles);
  if (csFiles.length || csProjects.length || razorFiles.length)
    A("csharp.build-and-analyzers", "NOT_PERFORMED", "NOT performed by this inventory. dotnet build / dotnet test run in the isolated Docker environment through cdas_test (not here). The third-party analyzers SecurityCodeScan, Meziantou.Analyzer and AsyncFixer are registered as deferred sensors and are NOT run by any CDAS tool today, so their findings do not exist; SARIF from a sandboxed run could be ingested but none is produced", [...csProjects.map((p) => p.path), ...csFiles], "Stage 8");
  const allEndpoints: Endpoint[] = [...node.endpoints, ...(cs?.endpoints ?? [])];

  /* ---------- reconciliation (no single source is the truth) ---------- */
  const documented = contracts.flatMap((c) => (c.kind === "openapi" ? c.operations : []));
  const matchedDocs = new Set<string>();
  const matchedRefs = new Set<number>();
  // Only production registrations reconcile documentation and references: a test-only route must not make a
  // documented operation or a client call look implemented.
  for (const e of allEndpoints) {
    if (e.origin !== "production" || e.kind !== "http" || e.path === null || e.method === null) continue;
    for (const d of documented) if ((d.method === e.method || e.method === "ALL") && normalizeTemplate(d.path) === normalizeTemplate(e.path)) { e.documented_by.push(d.source); matchedDocs.add(d.source); }
    refs.forEach((r, i) => {
      if (!pathMatches(e.path!, r.path) || (r.method !== null && r.method !== e.method && e.method !== "ALL")) return;
      matchedRefs.add(i);
      (r.from === "test" ? e.test_refs : e.client_refs).push(r.location);
    });
    e.documented_by.sort(byCodeUnit);
  }
  const documented_only = contracts.flatMap((c) => (c.kind === "graphql-sdl" ? [] : c.operations))
    .filter((d) => !matchedDocs.has(d.source)).map((d) => ({ method: d.method, path: d.path, source: d.source }));
  const unmatched_references = refs.filter((_r, i) => !matchedRefs.has(i)).map((r) => ({ method: r.method, path: r.path, location: r.location, from: r.from }));
  const graphql_operations = [...node.graphql_operations, ...contracts.filter((c) => c.kind === "graphql-sdl").flatMap((c) => c.operations.map((o) => ({ kind: o.method, name: o.path, source: o.source })))];

  /* ---------- C++: discovered, classified, deferred (never "no endpoints") ---------- */
  const cppSrc = files.filter((f) => CPP_SRC.test(f.path)).map((f) => f.path);
  const cppHdr = files.filter((f) => CPP_HDR.test(f.path)).map((f) => f.path);
  const hAmb = files.filter((f) => f.language === "c-or-cpp-header").map((f) => f.path);
  const cFiles = files.filter((f) => f.language === "c").map((f) => f.path);
  const cppProjects = projects.filter((p) => p.language === "cpp");
  const cppFrameworks = [...new Set(cppProjects.flatMap((p) => p.frameworks))].sort();
  const nativeUnits = [...cppSrc, ...cppHdr, ...hAmb, ...cFiles];
  let covered: string[] = [], uncovered: string[] = [];
  let headerReport: HeaderReport | null = null;
  if (nativeUnits.length || cppProjects.length) {
    const fw = cppFrameworks.length ? `network frameworks detected from build metadata: ${cppFrameworks.join(", ")}` : "no network framework detected from build metadata (custom servers, macros and vendored code are not visible this way)";
    A("cpp.endpoints", "NOT_PERFORMED", `C++ endpoint/route/handler inventory requires Clang AST / CodeQL semantic analysis (Stage 5B; steps that need compilation or build tracing wait for the Stage 8 sandbox). ${fw}. C++ endpoint coverage is incomplete; macro-driven and custom registrations remain unresolved until then.`, [...cppSrc, ...hAmb], "Stage 5B");
    A("cpp.security", "NOT_PERFORMED", "NOT performed by this inventory. The Stage 5B tree-sitter syntax analysis of the C++ files exists and runs in cdas_test (when a C++ project cannot be built), cdas_test_buffer and cdas_supply_chain_review (cpp-structure); run one of those for the syntax-level findings. Still not performed anywhere: C++ memory safety, undefined behavior, bounds/integer arithmetic, lifetimes, resources, concurrency, parsers/deserialization, network-facing code and FFI analysis: Stage 5B (static), Stage 10 (fuzzing/sanitizers, sandboxed), Stage 11 (native dependency supply chain)", nativeUnits, "Stage 5B / 10 / 11");
    A("cpp.values", "NOT_PERFORMED", "§34.9 monetary/quantity inventory for C++ requires semantic analysis (Stage 5B)", nativeUnits, "Stage 5B");
    A("cpp.interop", "NOT_PERFORMED", "extern \"C\" / exported symbol / JNI / N-API boundary detection in C++ source requires semantic analysis (Stage 5B); metadata-level boundaries are listed under inventory.interop", nativeUnits, "Stage 5B");
    headerReport = attributeHeaders({ files: files.map((f) => f.path), read, compileDbs, vcxprojs: vcxTexts, cmakes: cmakeTexts });
    const notDefinite = headerReport.headers.filter((h) => !h.result.startsWith("DEFINITE_"));
    if (notDefinite.length) A("cpp.header-language", "INCONCLUSIVE", "'.h' headers without a definitive C or C++ classification. DEFINITE_C/DEFINITE_CPP require an unconditional direct compilation of the header with an explicit language flag or property, agreement of every observed context, and no unresolved include in a context of another language. C_CONTEXT/CPP_CONTEXT/BOTH_C_AND_CPP record which translation units were observed including the header (consumption, not classification); project/target languages (CMake project()/enable_language(), .vcxproj ClInclude, target membership) are recorded but never classify a header. Per-header evidence: inventory.cpp.header_language. C/C++ coverage is not comprehensive: every '.h' stays in the cpp.* analysis units whatever its result", notDefinite.map((h) => h.path));
    if (headerReport.unresolved_includes.length) A("cpp.include-resolution", "INCONCLUSIVE", "#include directives not resolved statically (computed/macro includes, #include_next, or a name not found at the known search paths although a file of that name is in scope): headers they reach, and the languages they are consumed from, are unknown. No preprocessor or build was run", headerReport.unresolved_includes.map((u) => `${u.from} ${u.name}: ${u.reason}`));
    const dbFiles = compileDbs.flatMap((d) => d.files);
    covered = cppSrc.filter((s) => dbFiles.some((f) => f === s || f.endsWith(`/${s}`)));
    uncovered = cppSrc.filter((s) => !covered.includes(s));
    if (compileDbs.length === 0 && cppSrc.length) A("cpp.compile-metadata", "INCONCLUSIVE", "no compile_commands.json: semantic analysis needs per-file compilation metadata, and generating it means running the build configuration (Stage 8 sandbox)", cppSrc);
    else if (uncovered.length) A("cpp.compile-metadata", "INCONCLUSIVE", "C++ sources without an entry in compile_commands.json", uncovered);
  }

  /* ---------- interop boundaries from metadata ---------- */
  const interop: Inventory["inventory"]["interop"] = [];
  const addonDeps = ["node-addon-api", "nan", "node-gyp", "bindings", "node-gyp-build", "cmake-js", "prebuild", "@napi-rs/cli", "ffi-napi", "koffi"];
  const addon = [
    ...projects.filter((p) => p.format === "node-gyp").map((p) => p.path),
    ...projects.filter((p) => p.format === "package.json").flatMap((p) => p.dependencies.filter((d) => addonDeps.includes(d.name)).map((d) => `${p.path}: ${d.name}`)),
  ];
  if (addon.length) interop.push({ boundary: "Node.js ↔ native addon / FFI", evidence: addon.sort(byCodeUnit), status: "METADATA_ONLY" });
  const vcx = new Set(projects.filter((p) => p.format === "msbuild-vcxproj").map((p) => p.path));
  const csToNative = csProjects.flatMap((p) => p.references.filter((r) => /\.vcxproj$/i.test(r)).map((r) => `${p.path} → ${r}`));
  if (csToNative.length) interop.push({ boundary: "C# ↔ C++ (ProjectReference)", evidence: csToNative.sort(byCodeUnit), status: "METADATA_ONLY" });
  const clr = projects.filter((p) => p.toolchain.some((t) => t.key === "CLRSupport" && t.value !== "false")).map((p) => p.path);
  if (clr.length) interop.push({ boundary: "C++/CLI mixed managed/native assembly", evidence: clr, status: "METADATA_ONLY" });
  const mixed = projects.filter((p) => p.format === "sln" && p.references.some((r) => /\.csproj$/i.test(r)) && p.references.some((r) => /\.vcxproj$/i.test(r) || vcx.has(r))).map((p) => p.path);
  if (mixed.length) interop.push({ boundary: "mixed managed/native solution", evidence: mixed, status: "METADATA_ONLY" });
  const unsafe = csProjects.filter((p) => p.flags_of_interest.includes("AllowUnsafeBlocks=true")).map((p) => p.path);
  if (unsafe.length) interop.push({ boundary: "C# unsafe code (pointers / native memory)", evidence: unsafe, status: "METADATA_ONLY" });
  const shared = cppProjects.flatMap((p) => p.targets.filter((t) => /shared|module|DynamicLibrary/i.test(t.kind)).map((t) => `${p.path}: ${t.name} (${t.kind})`));
  if (shared.length) interop.push({ boundary: "shared library / C ABI export surface", evidence: shared.sort(byCodeUnit), status: "METADATA_ONLY" });

  if (cs && cs.inventory.interop.length) {
    const byKind = new Map<string, string[]>();
    for (const i of cs.inventory.interop) (byKind.get(i.kind) ?? byKind.set(i.kind, []).get(i.kind)!).push(`${i.location.path}:${i.location.line}${i.symbol ? ` ${i.symbol}` : ""}${i.library ? ` → ${i.library}` : ""}`);
    for (const [kind, ev] of [...byKind].sort((a, b) => byCodeUnit(a[0], b[0]))) interop.push({ boundary: `C# native interop: ${kind}`, evidence: ev.sort(byCodeUnit), status: "STATIC_SYNTAX" });
  }

  /* ---------- runtime is deferred ---------- */
  A("runtime.endpoints", "NOT_PERFORMED", "runtime route enumeration, authorization/error-path/adversarial endpoint tests and webhook runtime checks require the Stage 8 sandbox (Stage 9 adversaries); runtime-tested coverage is 0", [], "Stage 8 / 9");

  /* ---------- §34.9 envelopes, candidates, specification requests ---------- */
  let envelopes = loadEnvelopes(prepared.envelopes.text, prepared.policy, pointerResolver(reader));
  const deferred = (p: string): string | null =>
    /\.cs$/i.test(p) ? (cs ? null : `C# value analysis did not run: ${csUnavailable ?? "no C# analysis result"}`) : /\.(cshtml|razor)$/i.test(p) ? "Razor markup is not analyzed" : /\.(cpp|cc|cxx|c\+\+|cp|ixx|cppm|hpp|hh|hxx|h\+\+|ipp|tpp|inl|h|c)$/i.test(p) ? "C++ value analysis is deferred to Stage 5B" : null;
  const values = inventoryValues(graph, prepared.lexicon, prepared.policy, envelopes, deferred, cs?.declarations ?? []);
  let csharp: CsharpInventory | null = null;
  if (cs && csFacts) {
    const forbidden = DEFAULT_TYPE_POLICY.entries.find((e) => e.language === "csharp" && e.category === "money")?.forbidden ?? [];
    const r = evaluateCsharpRules(csFacts, values.candidates, forbidden, files);
    analyses.push(...r.analyses);
    csharp = { ...cs.inventory, rules: r.results, rule_summary: r.summary };
  }
  envelopes = blockForSelectors(envelopes, values.selector_errors, prepared.policy);
  if (modules.length === 0) A("node.values", "NOT_PERFORMED", "no JavaScript/TypeScript sources in scope", []);
  else A("node.values", "PARTIAL", `§34.9 candidates from lexicon v${prepared.lexicon.lexicon.lexicon_version} name matches and from value-moving sink arguments (positional, object/options properties, local const aliases, repository wrapper functions traced to the parameter properties they forward; explicit signatures from the lexicon: ${prepared.lexicon.lexicon.signatures.length}). At financial sinks every argument not marked non-value by an explicit signature is a candidate, whatever its name; at money-bearing database writes only lexicon-named or signature-declared arguments are. No type checker: values reaching sinks through reassignment, callbacks, dynamic dispatch or unresolved imports are not traced. Test sources are scanned; their candidates are NOT_APPLICABLE with path evidence`, modules.map((m) => m.path));
  if (values.unmapped_sink_arguments.length) A("node.values.sink-arguments", "INCONCLUSIVE", "arguments of value-moving sinks whose shape cannot be mapped statically (spread arguments/properties, computed keys): what they carry is unknown, so no category, range, unit or currency is assumed", values.unmapped_sink_arguments.map((u) => `${u.location.path}:${u.location.line} ${u.callee}: ${u.detail}`));

  /* ---------- coverage (raw counts; NOT_PERFORMED / INCONCLUSIVE are never verified) ---------- */
  const endpointNotPerformed = analyses.filter((a) => a.status === "NOT_PERFORMED" && /(\.endpoints|openapi-yaml|^config\.yaml)$/.test(a.analysis_id) && a.analysis_id !== "runtime.endpoints");
  const testPaths = new Set(files.filter((f) => f.test_evidence !== null).map((f) => f.path));
  const isTestUnit = (u: string): boolean => [...testPaths].some((p) => u === p || u.startsWith(`${p} `));
  const CS_UNRESOLVED = new Set(["csharp.endpoints.unresolved", "csharp.parse-errors", "csharp.conditional-compilation"]);
  const endpointInconclusiveUnits = analyses.filter((a) => a.status === "INCONCLUSIVE" && ((a.analysis_id.startsWith("node.") && !a.analysis_id.startsWith("node.values")) || CS_UNRESOLVED.has(a.analysis_id))).flatMap((a) => a.units);
  const npUnits = endpointNotPerformed.reduce((n, a) => n + a.units.length, 0);
  const count = (es: Endpoint[], extraInconclusive: number): Counts => ({
    discovered: es.length,
    documented: es.filter((e) => e.documented_by.length > 0).length,
    classified: es.filter((e) => e.status === "CLASSIFIED").length,
    statically_analyzed: es.filter((e) => e.statically_analyzed).length,
    test_referenced: es.filter((e) => e.test_refs.length > 0).length,
    runtime_tested: 0,
    not_performed: npUnits,
    inconclusive: es.filter((e) => e.status === "INCONCLUSIVE").length + extraInconclusive,
    documented_only: 0,
  });
  const prodEndpoints = allEndpoints.filter((e) => e.origin === "production");
  const testEndpoints = allEndpoints.filter((e) => e.origin === "test");
  const endpoints = count(prodEndpoints, endpointInconclusiveUnits.filter((u) => !isTestUnit(u)).length);
  endpoints.documented_only = documented_only.length;
  const test_endpoints = count(testEndpoints, endpointInconclusiveUnits.filter(isTestUnit).length);
  const hooks = prodEndpoints.filter((e) => e.webhook !== null);
  const webhooks = count(hooks, 0);
  webhooks.inconclusive += hooks.filter((e) => e.status === "CLASSIFIED" && Object.values(e.webhook!.chain).some((s) => s.status === "NOT_ANALYZED")).length;
  const countConsumers = (cs: typeof node.consumers): Counts => ({
    ...zero(), discovered: cs.length, classified: cs.filter((c) => c.status === "CLASSIFIED").length,
    statically_analyzed: cs.filter((c) => c.chain.processing.status !== "NOT_ANALYZED").length,
    inconclusive: cs.filter((c) => c.status === "INCONCLUSIVE").length, not_performed: npUnits,
  });
  const consumers = countConsumers(node.consumers.filter((c) => c.origin === "production"));
  const test_consumers = countConsumers(node.consumers.filter((c) => c.origin === "test"));

  /* ---------- gate (never claims complete endpoint verification in Stage 4a) ---------- */
  const blockers: string[] = [];
  blockers.push(prodEndpoints.length === 0
    ? "ENDPOINTS_NONE_DISCOVERED: no production endpoints were discovered statically; this is not evidence that the repository has none"
    : `ENDPOINT_RUNTIME_NOT_PERFORMED: 0 of ${prodEndpoints.length} discovered production endpoints runtime-tested (Stage 8 sandbox)`);
  for (const a of analyses) if (a.status === "NOT_PERFORMED" || a.status === "INCONCLUSIVE") blockers.push(`${a.status}:${a.analysis_id}: ${a.reason}`);
  for (const e of allEndpoints) if (e.status === "INCONCLUSIVE") blockers.push(`INCONCLUSIVE_ENDPOINT:${e.endpoint_id} at ${e.registration.path}:${e.registration.line}: ${e.reasons.join("; ")}`);
  for (const r of (csharp?.rules ?? []).filter((x) => x.origin === "production")) blockers.push(`${r.status === "FAIL" ? "RULE_VIOLATION" : "RULE_NOT_PERFORMED"}:${r.rule_id} at ${r.location.path}:${r.location.line}: ${r.message}`);
  for (const c of node.consumers) if (c.status === "INCONCLUSIVE") blockers.push(`INCONCLUSIVE_CONSUMER:${c.consumer_id} at ${c.registration.path}:${c.registration.line}: ${c.reasons.join("; ")}`);
  if (prepared.lexicon.extension.status === "BLOCKED") blockers.push(`LEXICON_EXTENSION_BLOCKED: ${prepared.lexicon.extension.issues.map((i) => `${i.code}: ${i.message}`).join("; ")}`);
  if (envelopes.status === "BLOCKED") blockers.push(`ENVELOPE_FILE_BLOCKED: ${envelopes.errors.map((e) => `${e.code}${e.declaration_id ? `(${e.declaration_id})` : ""}`).join(", ")}`);
  for (const c of envelopes.conflicts) blockers.push(`POLICY_CONFLICT:${c.request.request_id}: ${c.declaration_id} vs ${c.ceiling_id}`);
  for (const s of values.spec_requests) blockers.push(`SPEC_REQUEST_OPEN:${s.request.request_id}: ${s.request.subject.field}`);

  const inv: Inventory = {
    schema: INVENTORY_SCHEMA,
    cdas: { stage: "5", tool: TOOL_ID, parser: { name: "typescript", version: ts.version }, csharp: csharp === null ? null : { helper: csharp.helper.id, roslyn_version: csharp.helper.roslyn_version, language_version: csharp.helper.language_version, mode: "SYNTAX_ONLY", helper_hash: csharp.helper.hash } },
    binding: {
      subject_hash: binding.subject_hash, binding_hash: bindingHash(binding), components: binding.components,
      catalog: { version: CATALOG_VERSION, hash: catalogHash() },
      lexicon: { version: prepared.lexicon.lexicon.lexicon_version, hash: prepared.lexicon.hash, default_hash: prepared.lexicon.default_hash },
      cdas_policy: { version: prepared.policy.policy.policy_version, hash: prepared.policy.hash, source: prepared.policy.source },
      declaration_set_hash: envelopes.declaration_set_hash,
      deps: snapshotDeps(binding, ["subject", "component:policy", "component:rule_set", "component:scope", "component:limits"]),
    },
    files: {
      total: files.length,
      by_language: Object.fromEntries([...files.reduce((m, f) => (f.language ? m.set(f.language, (m.get(f.language) ?? 0) + 1) : m), new Map<string, number>())].sort((a, b) => byCodeUnit(a[0], b[0]))),
      unclassified: files.filter((f) => f.language === null && f.roles.length === 0).length,
    },
    inventory: {
      projects,
      lockfiles: pick(files, "lockfile"), ci: pick(files, "ci"), config: pick(files, "config"), tests: files.filter((f) => f.test_evidence !== null).map((f) => ({ path: f.path, evidence: f.test_evidence! })),
      dockerfiles: files.filter((f) => f.roles.includes("dockerfile")).map((f) => ({ path: f.path, facts: /compose/i.test(f.path) ? [] : dockerfileFacts(read(f.path) ?? "") })),
      contracts: contracts.map((c) => ({ path: c.path, kind: c.kind, status: c.status, reasons: c.reasons, version: c.version, operations: c.operations.length })),
      frameworks: frameworkList(projects, node.frameworks),
      entry_points: projects.flatMap((p) => p.entry_points.map((e) => ({ path: p.path, kind: e.kind, value: e.value, line: e.line })))
        .concat(files.filter((f) => f.roles.includes("dockerfile") && !/compose/i.test(f.path)).flatMap((f) => dockerfileFacts(read(f.path) ?? "").filter((x) => x.key === "ENTRYPOINT" || x.key === "CMD").map((x) => ({ path: f.path, kind: `docker:${x.key}`, value: x.value, line: x.line })))),
      cpp: {
        sources: cppSrc.length, headers: cppHdr.length, ambiguous_headers: hAmb.length,
        build_metadata: cppProjects.map((p) => ({ path: p.path, format: p.format, status: p.status })),
        targets: cppProjects.flatMap((p) => p.targets.map((t) => ({ project: p.path, name: t.name, kind: t.kind, unresolved: t.unresolved }))),
        toolchain: cppProjects.flatMap((p) => p.toolchain.map((t) => ({ path: p.path, key: t.key, value: t.value }))),
        flags_of_interest: [...cppProjects, ...csProjects].flatMap((p) => p.flags_of_interest.map((flag) => ({ path: p.path, flag }))),
        compile_db: { present: compileDbs.length > 0, covered_sources: covered.length, uncovered_sources: compileDbs.length ? uncovered : cppSrc },
        network_frameworks: cppFrameworks,
        header_language: headerReport === null ? null : {
          counts: Object.fromEntries((["DEFINITE_C", "DEFINITE_CPP", "C_CONTEXT", "CPP_CONTEXT", "BOTH_C_AND_CPP", "INCONCLUSIVE"] as const).map((r) => [r, headerReport!.headers.filter((h) => h.result === r).length])),
          headers: headerReport.headers,
          translation_units: headerReport.translation_units,
          compile_entries: headerReport.compile_entries,
          unresolved_includes: headerReport.unresolved_includes,
          external_includes: headerReport.external_includes,
        },
      },
      interop,
    },
    analyses: analyses.sort((a, b) => byCodeUnit(a.analysis_id, b.analysis_id)),
    endpoints: allEndpoints,
    csharp,
    documented_only, unmatched_references,
    consumers: node.consumers,
    graphql_operations,
    coverage: { endpoints, webhooks, consumers, test_endpoints, test_consumers },
    values: {
      lexicon_extension: { status: prepared.lexicon.extension.status, issues: prepared.lexicon.extension.issues },
      envelope_file: {
        path: envelopes.path, status: envelopes.status, errors: envelopes.errors,
        effective: envelopes.effective.map((d) => d.declaration_id).sort(byCodeUnit), conflicts: envelopes.conflicts,
      },
      candidates: values.candidates,
      spec_requests: values.spec_requests,
    },
    gate: { complete_endpoint_verification: false, complete_configuration_coverage: false, clean: blockers.length === 0, blockers },
  };
  capture?.({ graph, node, values, envelopes, lexicon: prepared.lexicon, policy: prepared.policy, files, read, csharp_facts: csFacts, csharp_unavailable: csUnavailable });
  return InventorySchema.parse(inv);
}

const pick = (files: ClassifiedFile[], role: ClassifiedFile["roles"][number]): string[] => files.filter((f) => f.roles.includes(role)).map((f) => f.path);

function frameworkList(projects: ProjectRecord[], nodeUse: Map<string, Set<string>>): Inventory["inventory"]["frameworks"] {
  const ev = new Map<string, Set<string>>();
  const add = (id: string, e: string): void => { (ev.get(id) ?? ev.set(id, new Set()).get(id)!).add(e); };
  for (const p of projects) for (const f of p.frameworks) add(`${p.language}:${f}`, p.path);
  for (const [f, xs] of nodeUse) for (const x of xs) add(`node:${f}`, x);
  return [...ev].map(([k, e]) => {
    const [language, id] = k.split(/:(.*)/s) as [string, string];
    const entry = FRAMEWORKS.find((f) => f.id === id && f.language === language)!;
    return { framework: id, language, adapter: entry.adapter, deferred_to: entry.deferred_to, evidence: [...e].sort(byCodeUnit) };
  }).sort((a, b) => byCodeUnit(`${a.language}:${a.framework}`, `${b.language}:${b.framework}`));
}

/* ---------- one-call entry point (used by MCP cdas_inventory) ---------- */

/**
 * Folders CDAS itself writes when its cache root defaults to <project>/temp (sandbox copies, environments, reports...). They are never part
 * of the reviewed project. Only these named subfolders are denied, not temp/ as a whole, so a project's own temp/ source is still reviewed.
 */
export const CDAS_GENERATED_DENY: readonly string[] = Object.freeze([
  "temp/sandbox/", "temp/cache/", "temp/environments/", "temp/workspaces/", "temp/report-runs/", "temp/intake/", "temp/measurements/", "temp/logs/", "temp/user-packages/",
  "**/.cdas-app/", "**/.playwright/", "**/.cdas-cache/",
]);

export const DEFAULT_INVENTORY_SCOPE: ScopeSpec = Object.freeze({
  allow: ["**"], deny: ["node_modules/", "**/node_modules/", ...CDAS_GENERATED_DENY], tools: [REPO_INTEL_TOOL],
}) as ScopeSpec;

export interface RunInventoryOptions { scope?: ScopeSpec; policy?: LoadedPolicy; limits?: Limits }

function bindInventorySource(root: string, opts: RunInventoryOptions, limits: Limits, prepared: PreparedInputs): SourceBinding {
  return computeBinding({
    root, scope: opts.scope ?? DEFAULT_INVENTORY_SCOPE, limits, env: {},
    components: { rule_set: prepared.rule_set_component, policy: prepared.policy_component, context: "none (Stage 4b not built)", config: hashJson({ tool: TOOL_ID }) },
    tools: [{ name: "cdas.repo-intel", version: TOOL_ID }, { name: "typescript", version: ts.version }],
  });
}

/** Revalidate the exact repo-intel source binding without constructing its project or endpoint inventory. */
export function captureInventoryBinding(root: string, opts: RunInventoryOptions = {}): SourceBinding {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const prepared = prepareInputs(root, limits, opts.policy ?? defaultPolicy());
  return bindInventorySource(root, opts, limits, prepared);
}

/**
 * Preflight (git config as data; computeBinding re-checks before every git call) → prepare declaration inputs →
 * bind → inventory. Throws InventoryError /
 * LimitExceededError / PolicyError explicitly; never returns a partial result silently.
 */
export function runInventory(root: string, opts: RunInventoryOptions = {}, capture?: (c: InventoryCapture) => void): { inventory: Inventory; binding: SourceBinding } {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const prepared = prepareInputs(root, limits, opts.policy ?? defaultPolicy());
  const binding = bindInventorySource(root, opts, limits, prepared);
  return { inventory: buildInventory(root, binding, prepared, capture), binding };
}
