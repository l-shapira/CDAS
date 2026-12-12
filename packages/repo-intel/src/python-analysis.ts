import { z } from "zod";
import { bindingHash, type SourceBinding } from "@cdas/store";
import { runInventory, type InventoryCapture, type RunInventoryOptions } from "./inventory.js";
import { loadPythonParser, type PythonParser, type PythonSyntaxNode } from "./python-parser.js";
import { type Analysis } from "./schemas.js";
import { byCodeUnit } from "./source.js";

export const PYTHON_ANALYSIS_SCHEMA = "cdas.python_analysis.v1" as const;
const Location = z.strictObject({ path: z.string(), line: z.number().int().positive(), column: z.number().int().positive(), end_line: z.number().int().positive(), end_column: z.number().int().positive() });
export const PythonAnalysisSchema = z.strictObject({
  schema: z.literal(PYTHON_ANALYSIS_SCHEMA),
  tool: z.literal("cdas.repo-intel.python@stage-5"),
  mode: z.literal("SYNTAX_AND_STRUCTURE_ONLY"),
  binding: z.strictObject({ subject_hash: z.string().regex(/^[0-9a-f]{64}$/), binding_hash: z.string().regex(/^[0-9a-f]{64}$/) }),
  parser: z.strictObject({ runtime: z.string(), runtime_version: z.string(), grammar: z.string(), grammar_version: z.string(), grammar_sha256: z.string().regex(/^[0-9a-f]{64}$/), abi: z.number().int() }).nullable(),
  files: z.array(z.strictObject({ path: z.string(), origin: z.enum(["production", "test"]), status: z.enum(["PARSED", "PARSED_WITH_ERRORS", "NOT_PARSED"]), error_count: z.number().int().nonnegative(), first_error: Location.nullable(), reason: z.string().nullable() })),
  structures: z.array(z.strictObject({ kind: z.enum(["module", "class", "function", "async_function", "import", "from_import", "decorator"]), name: z.string(), location: Location, enclosing_symbol: z.string().nullable() })),
  call_observations: z.array(z.strictObject({ callee: z.string(), callee_text: z.string(), resolution: z.enum(["LITERAL", "IMPORT_ALIAS", "BUILTIN"]), category: z.enum(["dynamic-execution", "process-execution", "unsafe-deserialization", "unsafe-parser", "file-access"]), location: Location, enclosing_symbol: z.string().nullable(), evidence_basis: z.literal("SYNTAX_STRUCTURE"), status: z.literal("OBSERVATION") })),
  analyses: z.array(z.object({ analysis_id: z.string(), status: z.enum(["PERFORMED", "PARTIAL", "NOT_PERFORMED", "INCONCLUSIVE"]), reason: z.string(), units: z.array(z.string()), deferred_to: z.string().nullable() })),
  gate: z.strictObject({ clean: z.boolean(), blockers: z.array(z.string()) }),
});
export type PythonAnalysis = z.infer<typeof PythonAnalysisSchema>;

export interface PythonSourceFile { path: string; text: string; origin: "production" | "test" }
export interface AnalyzePythonInput { files: PythonSourceFile[]; parser: PythonParser | null; parserUnavailableReason: string | null; binding: { subject_hash: string; binding_hash: string }; maxFileBytes?: number }
const TOOL = "cdas.repo-intel.python@stage-5" as const;
const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;
const RISKY = new Map<string, PythonAnalysis["call_observations"][number]["category"]>([
  ["eval", "dynamic-execution"], ["exec", "dynamic-execution"], ["compile", "dynamic-execution"], ["__import__", "dynamic-execution"],
  ["os.system", "process-execution"], ["os.popen", "process-execution"], ["subprocess.run", "process-execution"], ["subprocess.Popen", "process-execution"], ["subprocess.call", "process-execution"],
  ["subprocess.check_call", "process-execution"], ["subprocess.check_output", "process-execution"],
  ["pickle.load", "unsafe-deserialization"], ["pickle.loads", "unsafe-deserialization"], ["marshal.loads", "unsafe-deserialization"],
  ["yaml.load", "unsafe-parser"], ["yaml.unsafe_load", "unsafe-parser"], ["builtins.open", "file-access"],
]);
/** Bare names that resolve to a builtin unless the file imports something under the same name. */
const BUILTINS = new Set(["eval", "exec", "compile", "__import__", "open"]);
const BUILTIN_ALIASES: Record<string, string> = { open: "builtins.open" };
const compact = (t: string): string => t.replace(/\s+/g, "");

/**
 * File-wide import aliases: `import subprocess as sp` → sp=subprocess; `from subprocess import run as r` → r=subprocess.run.
 * Scope, shadowing and reassignment are not modelled; star and relative imports are recorded as unresolvable.
 */
function importAliases(root: PythonSyntaxNode): { aliases: Map<string, string>; unresolvable: string[] } {
  const aliases = new Map<string, string>();
  const unresolvable: string[] = [];
  const bind = (n: PythonSyntaxNode, prefix: string | null): void => {
    if (n.type === "dotted_name") {
      const full = compact(n.text);
      if (prefix === null) { const head = full.split(".")[0]!; aliases.set(head, head); } else aliases.set(full, `${prefix}.${full}`);
    } else if (n.type === "aliased_import") {
      const name = n.childForFieldName("name"), alias = n.childForFieldName("alias");
      if (name && alias) aliases.set(alias.text, prefix === null ? compact(name.text) : `${prefix}.${compact(name.text)}`);
    }
  };
  for (const node of root.descendantsOfType(["import_statement", "import_from_statement"])) {
    if (node.type === "import_statement") { for (const c of node.namedChildren) bind(c, null); continue; }
    const mod = node.childForFieldName("module_name");
    if (!mod || mod.type !== "dotted_name") { unresolvable.push(node.text.slice(0, 120)); continue; }
    for (const c of node.namedChildren) {
      if (c.startIndex === mod.startIndex) continue;
      if (c.type === "wildcard_import") unresolvable.push(node.text.slice(0, 120)); else bind(c, compact(mod.text));
    }
  }
  return { aliases, unresolvable };
}

function resolveCallee(text: string, aliases: Map<string, string>): { callee: string; resolution: "LITERAL" | "IMPORT_ALIAS" | "BUILTIN" } {
  const dot = text.indexOf(".");
  const head = dot < 0 ? text : text.slice(0, dot);
  const mapped = aliases.get(head);
  if (mapped !== undefined) {
    const callee = dot < 0 ? mapped : mapped + text.slice(dot);
    return { callee, resolution: callee === text ? "LITERAL" : "IMPORT_ALIAS" };
  }
  if (dot < 0 && BUILTINS.has(text)) return { callee: BUILTIN_ALIASES[text] ?? text, resolution: "BUILTIN" };
  return { callee: text, resolution: "LITERAL" };
}

const loc = (path: string, n: PythonSyntaxNode) => ({ path, line: n.startPosition.row + 1, column: n.startPosition.column + 1, end_line: n.endPosition.row + 1, end_column: n.endPosition.column + 1 });
function calleeOf(n: PythonSyntaxNode): string | null {
  const f = n.childForFieldName("function");
  if (!f) return null;
  return f.text.replace(/\s+/g, "");
}
function analyzeFile(file: PythonSourceFile, parser: PythonParser, maxBytes: number) {
  if (Buffer.byteLength(file.text, "utf8") > maxBytes) return { result: null, reason: `file exceeds ${maxBytes} byte syntax analysis limit` };
  const tree = parser.parse(file.text);
  if (!tree) return { result: null, reason: "parser returned no syntax tree" };
  try {
    const structures: PythonAnalysis["structures"] = [];
    const call_observations: PythonAnalysis["call_observations"] = [];
    const errors: PythonSyntaxNode[] = [];
    const { aliases, unresolvable } = importAliases(tree.root);
    structures.push({ kind: "module", name: file.path, location: loc(file.path, tree.root), enclosing_symbol: null });
    const stack: Array<{ node: PythonSyntaxNode; enclosing: string | null }> = [{ node: tree.root, enclosing: null }];
    while (stack.length) {
      const { node, enclosing } = stack.pop()!;
      let nextEnclosing = enclosing;
      if (node.type === "class_definition" || node.type === "function_definition") {
        const name = node.childForFieldName("name")?.text ?? "<unresolved>";
        const asyncFn = node.type === "function_definition" && /\basync\s+def\b/.test(node.text.slice(0, 32));
        const kind = node.type === "class_definition" ? "class" : asyncFn ? "async_function" : "function";
        structures.push({ kind, name, location: loc(file.path, node), enclosing_symbol: enclosing });
        nextEnclosing = enclosing ? `${enclosing}.${name}` : name;
      } else if (node.type === "import_statement" || node.type === "import_from_statement") {
        structures.push({ kind: node.type === "import_statement" ? "import" : "from_import", name: node.text.slice(0, 240), location: loc(file.path, node), enclosing_symbol: enclosing });
      } else if (node.type === "decorator") {
        structures.push({ kind: "decorator", name: node.text.slice(0, 240), location: loc(file.path, node), enclosing_symbol: enclosing });
      } else if (node.type === "call") {
        const text = calleeOf(node);
        const resolved = text === null ? null : resolveCallee(text, aliases);
        const category = resolved === null ? undefined : RISKY.get(resolved.callee);
        if (text !== null && resolved !== null && category) call_observations.push({ callee: resolved.callee, callee_text: text, resolution: resolved.resolution, category, location: loc(file.path, node), enclosing_symbol: enclosing, evidence_basis: "SYNTAX_STRUCTURE", status: "OBSERVATION" });
      }
      for (let i = node.namedChildren.length - 1; i >= 0; i--) stack.push({ node: node.namedChildren[i]!, enclosing: nextEnclosing });
    }
    // MISSING tokens (e.g. an absent ")") are anonymous, so the structure walk over named children cannot see them:
    // descend through every child of each subtree that reports an error.
    const errStack: PythonSyntaxNode[] = tree.root.hasError ? [tree.root] : [];
    while (errStack.length) {
      const n = errStack.pop()!;
      if (n.isError || n.isMissing) errors.push(n);
      for (const c of n.children) if (c.hasError || c.isError || c.isMissing) errStack.push(c);
    }
    if (tree.root.hasError && errors.length === 0) errors.push(tree.root);
    structures.sort((a, b) => byCodeUnit(a.location.path, b.location.path) || a.location.line - b.location.line || a.location.column - b.location.column || byCodeUnit(a.kind, b.kind) || byCodeUnit(a.name, b.name));
    call_observations.sort((a, b) => a.location.line - b.location.line || a.location.column - b.location.column || byCodeUnit(a.callee, b.callee));
    return { result: { status: errors.length ? "PARSED_WITH_ERRORS" as const : "PARSED" as const, error_count: errors.length, first_error: errors.length ? loc(file.path, errors.sort((a, b) => a.startIndex - b.startIndex)[0]!) : null, structures, call_observations, unresolvable_imports: unresolvable }, reason: null };
  } finally { tree.delete(); }
}

export function analyzePythonSources(input: AnalyzePythonInput): PythonAnalysis {
  const maxBytes = input.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const files = [...input.files].sort((a, b) => byCodeUnit(a.path, b.path));
  const fileResults: PythonAnalysis["files"] = [];
  const structures: PythonAnalysis["structures"] = [];
  const call_observations: PythonAnalysis["call_observations"] = [];
  const blockers: string[] = [];
  const unresolvedImports: string[] = [];
  for (const file of files) {
    if (!input.parser) {
      const reason = input.parserUnavailableReason ?? "Python parser unavailable";
      fileResults.push({ path: file.path, origin: file.origin, status: "NOT_PARSED", error_count: 0, first_error: null, reason });
      if (file.origin === "production") blockers.push(`${file.path}: ${reason}`);
      continue;
    }
    const analyzed = analyzeFile(file, input.parser, maxBytes);
    if (analyzed.result === null) {
      fileResults.push({ path: file.path, origin: file.origin, status: "NOT_PARSED", error_count: 0, first_error: null, reason: analyzed.reason });
      if (file.origin === "production") blockers.push(`${file.path}: ${analyzed.reason}`);
      continue;
    }
    fileResults.push({ path: file.path, origin: file.origin, status: analyzed.result.status, error_count: analyzed.result.error_count, first_error: analyzed.result.first_error, reason: analyzed.result.error_count ? "Tree-sitter reported syntax errors; the tree is partial and no semantic interpretation is claimed" : null });
    structures.push(...analyzed.result.structures);
    call_observations.push(...analyzed.result.call_observations);
    for (const imp of analyzed.result.unresolvable_imports) unresolvedImports.push(`${file.path}: ${imp}`);
    if (file.origin === "production" && analyzed.result.status === "PARSED_WITH_ERRORS") blockers.push(`${file.path}: syntax errors make structural coverage partial`);
  }
  const units = files.map((f) => f.path);
  const analyses: Analysis[] = [
    { analysis_id: "python.syntax-structure", status: input.parser ? (fileResults.some((f) => f.status !== "PARSED") ? "PARTIAL" : "PERFORMED") : "NOT_PERFORMED", reason: input.parser ? "Tree-sitter syntax structure extracted; imports are not resolved and Python semantics are not evaluated" : input.parserUnavailableReason ?? "Python parser unavailable", units, deferred_to: null },
    { analysis_id: "python.call-observations", status: input.parser && files.length ? "PARTIAL" : "NOT_PERFORMED", reason: input.parser && files.length
      ? `selected callees (${[...RISKY.keys()].sort(byCodeUnit).join(", ")}) matched by literal text, file-wide import aliases and bare builtins; shadowing, reassignment, getattr/dynamic dispatch, re-exports, relative and star imports are not resolved, so the absence of an observation is not evidence of absence${unresolvedImports.length ? `; unresolvable imports: ${[...unresolvedImports].sort(byCodeUnit).slice(0, 20).join(" | ")}${unresolvedImports.length > 20 ? ` (+${unresolvedImports.length - 20} more)` : ""}` : ""}`
      : "no Python source was parsed", units, deferred_to: null },
    { analysis_id: "python.security-semantics", status: "NOT_PERFORMED", reason: "Call observations are syntax candidates only; no control/data flow, reachability, framework semantics, or exploitability analysis is performed", units, deferred_to: "Python semantic/data-flow adapter" },
  ];
  if (files.length) blockers.push("Python security semantics, reachability, and data flow are NOT_PERFORMED");
  const parserIdentity = input.parser?.identity;
  return PythonAnalysisSchema.parse({
    schema: PYTHON_ANALYSIS_SCHEMA, tool: TOOL, mode: "SYNTAX_AND_STRUCTURE_ONLY", binding: input.binding,
    parser: parserIdentity ? { runtime: parserIdentity.runtime.name, runtime_version: parserIdentity.runtime.version, grammar: parserIdentity.grammar.name, grammar_version: parserIdentity.grammar.version, grammar_sha256: parserIdentity.grammar.sha256, abi: parserIdentity.grammar.abi } : null,
    files: fileResults, structures, call_observations, analyses, gate: { clean: files.length === 0 && blockers.length === 0, blockers: [...new Set(blockers)].sort(byCodeUnit) },
  });
}

export async function runPythonAnalysis(root: string, opts: RunInventoryOptions & { parser?: PythonParser | null; maxFileBytes?: number } = {}): Promise<{ analysis: PythonAnalysis; binding: SourceBinding; capture: InventoryCapture }> {
  let capture: InventoryCapture | null = null;
  const { binding } = runInventory(root, opts, (c) => { capture = c; });
  if (capture === null) throw new Error("inventory did not produce intermediate results");
  return { analysis: await pythonAnalysisFromInventory(binding, capture, opts), binding, capture };
}

/** The Stage 5 Python analysis of one inventory run (runPythonAnalysis, and Stage 11 on its shared binding). */
export async function pythonAnalysisFromInventory(binding: SourceBinding, c: InventoryCapture, opts: { parser?: PythonParser | null; maxFileBytes?: number } = {}): Promise<PythonAnalysis> {
  const loaded = opts.parser === undefined ? await loadPythonParser() : opts.parser === null ? { ok: false as const, reason: "parser disabled by caller" } : { ok: true as const, parser: opts.parser };
  const pythonFiles = c.files.filter((f) => f.language === "python").sort((a, b) => byCodeUnit(a.path, b.path));
  const sources: PythonSourceFile[] = [];
  const unsupported: Array<{ path: string; origin: "production" | "test"; reason: string }> = [];
  for (const file of pythonFiles) {
    // Notebooks are inventoried but require a JSON/cell adapter before their code cells can be parsed.
    const origin = file.test_evidence !== null ? "test" : "production";
    if (/\.ipynb$/i.test(file.path)) { unsupported.push({ path: file.path, origin, reason: "Jupyter notebook JSON/cell extraction is NOT_PERFORMED" }); continue; }
    const text = c.read(file.path);
    if (text === null) { unsupported.push({ path: file.path, origin, reason: "source is unreadable or is a symlink; source was not followed" }); continue; }
    sources.push({ path: file.path, text, origin });
  }
  const analysis = analyzePythonSources({
    files: sources,
    parser: loaded.ok ? loaded.parser : null,
    parserUnavailableReason: loaded.ok ? null : loaded.reason,
    binding: { subject_hash: binding.subject_hash, binding_hash: bindingHash(binding) },
    ...(opts.maxFileBytes === undefined ? {} : { maxFileBytes: opts.maxFileBytes }),
  });
  for (const item of unsupported) {
    analysis.files.push({ path: item.path, origin: item.origin, status: "NOT_PARSED", error_count: 0, first_error: null, reason: item.reason });
    analysis.gate.clean = false;
    analysis.gate.blockers.push(`${item.path}: ${item.reason}`);
  }
  analysis.files.sort((a, b) => byCodeUnit(a.path, b.path));
  const syntaxCoverage = analysis.analyses.find((a) => a.analysis_id === "python.syntax-structure");
  if (syntaxCoverage) {
    syntaxCoverage.units = pythonFiles.map((f) => f.path);
    if (unsupported.length && syntaxCoverage.status !== "NOT_PERFORMED") syntaxCoverage.status = "PARTIAL";
    if (pythonFiles.length === 0) syntaxCoverage.status = "NOT_PERFORMED";
  }
  analysis.gate.blockers.sort(byCodeUnit);
  return PythonAnalysisSchema.parse(analysis);
}
