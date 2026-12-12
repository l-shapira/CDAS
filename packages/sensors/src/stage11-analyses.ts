/**
 * Stage 11 analysis registry and analysis inventory (user decisions 2026-10-22, "CDAS is a code reviewer, not an auditor").
 *
 * The registry lists the analysis capabilities Stage 11 actually has: one entry per implemented analysis, with its class, what it
 * really examines and how a run is judged complete. The class says what the tool analyzes, never merely that it accepts a repository
 * path. Source analyses carry a level: A (substantive implementation analysis: it examines implementation code and can report
 * code-level findings; READY_FOR_REVIEW needs one completed) or B (supporting check: useful evidence, never sufficient on its own).
 * Native code has no registered analysis: Gate D reports it NOT_PERFORMED, and no entry pretends otherwise.
 *
 * The inventory is the per-review outcome of every registry entry, including entries that did not run (NOT_PERFORMED with a reason
 * code), with the scope each examined and did not. Outcomes: PASS (completed, validated, nothing violating its criteria), FAIL
 * (completed, validated findings), INCONCLUSIVE (evidence exists but not for its full scope), NOT_PERFORMED (did not run or produced
 * nothing usable), NOT_APPLICABLE (its applicability rule does not match the discovered tree; never used when discovery failed).
 */

import { bindingHash, type SourceBinding } from "@cdas/store";
import type { BoundFile } from "@cdas/runner";
import type { ReviewSourceAnalyses } from "@cdas/repo-intel";

export const STAGE11_ANALYSIS_REGISTRY_VERSION = "cdas.stage11_analysis_registry.v1";

export const ANALYSIS_CLASSES = ["DISCOVERY", "SOURCE_CODE", "SECRETS", "DEPENDENCY_VULNERABILITY", "CI_WORKFLOW", "CI_POSTURE", "NATIVE_SUPPLY_CHAIN"] as const;
export type AnalysisClass = (typeof ANALYSIS_CLASSES)[number];
export const ANALYSIS_GATES = ["GateA_Inventory", "GateB_Secrets", "GateC_Vulnerabilities", "GateD_NativeCoverage", "GateE_CIPosture", "GateS_SourceAnalysis"] as const;
export type AnalysisGate = (typeof ANALYSIS_GATES)[number];
export const ANALYSIS_STATUSES = ["PASS", "FAIL", "INCONCLUSIVE", "NOT_PERFORMED", "NOT_APPLICABLE"] as const;
export type AnalysisStatus = (typeof ANALYSIS_STATUSES)[number];

export interface AnalysisRegistration {
  analysis_id: string;
  analysis_class: AnalysisClass;
  /** Source analyses only: "A" substantive implementation analysis, "B" supporting check. null for every other class. */
  source_level: "A" | "B" | null;
  /** The implementation that performs it (CDAS tool id or pinned scanner) and the registered version of this analysis. */
  implementation: string;
  version: string;
  gate: AnalysisGate;
  /** What the analysis actually does (never described as deeper than it is). */
  method: string;
  subject_types: string[];
  languages: string[];
  applicability_rule: string;
  required_inputs: string[];
  execution_requirements: string[];
  completion_criteria: string;
  output_format: string;
  failure_reason_codes: string[];
  /** What the analysis cannot examine even when it completes (reported with every outcome; not an INCONCLUSIVE cause). */
  scope_limitations: string[];
}

const IN_PROCESS = "in-process CDAS analyzer on the bound files (binding-verified reads); executes no repository code; no Docker, no network";
const SCANNER_SANDBOX = "pinned scanner in the verified cdas-scanners image (catalog-approved digest, binary identity), network none, read-only copy of the bound tree";
const SOURCE_FAILURES = ["INVENTORY_FAILED", "ANALYZER_ERROR", "PARSER_UNAVAILABLE", "NO_UNIT_ANALYZED", "SOURCE_BINDING_MISMATCH"];
const SCANNER_FAILURES = ["BLOCKED_CATALOG_UNVERIFIED", "CONTAINMENT_UNAVAILABLE", "TIMEOUT_EXCEEDED", "MALFORMED_OUTPUT", "PROCESS_ERROR", "CLEANUP_UNVERIFIED", "REVISION_MISMATCH"];
/** Scanners whose reported paths are checked against the bound tree: outside /work, or in /work but not a reviewed file. */
const SOURCE_CHECKED_SCANNERS = ["gitleaks", "osv-scanner", "zizmor"] as const;
const SOURCE_PROVENANCE_FAILURES = ["SCOPE_ESCAPE_REJECTED", "OUTPUT_SOURCE_MISMATCH"];

export const STAGE11_ANALYSIS_REGISTRY: readonly AnalysisRegistration[] = Object.freeze([
  {
    analysis_id: "cdas.discovery.stage11", analysis_class: "DISCOVERY", source_level: "B", implementation: "cdas.supply_chain_review@stage-11", version: "1", gate: "GateA_Inventory",
    method: "Inventory of the bound tree against CDAS dependency-file patterns: manifests, lockfiles, lock links, lock graph evidence, workflows, native build configurations",
    subject_types: ["manifest", "lockfile", "workflow", "native-build-config"], languages: ["*"], applicability_rule: "always (every review)",
    required_inputs: ["bound file list (path, sha256)"], execution_requirements: [IN_PROCESS], completion_criteria: "every bound file classified; unreadable or changed files reported, never read as empty",
    output_format: "Stage11Discovery + LockCoverage[]", failure_reason_codes: [], scope_limitations: ["preparation for review, not code analysis", "dependency trees (node_modules) are excluded"],
  },
  {
    analysis_id: "cdas.source.node-dataflow", analysis_class: "SOURCE_CODE", source_level: "A", implementation: "cdas.repo-intel.dataflow@stage-6", version: "cdas.dataflow.v1", gate: "GateS_SourceAnalysis",
    method: "Syntax-only backward dataflow from value-bearing sink arguments to request/message/constant/configuration origins over the module graph, with CDAS flow rules (envelope guard, approval bypass, field transposition)",
    subject_types: ["implementation source"], languages: ["javascript", "typescript"], applicability_rule: "at least one bound in-scope .js/.mjs/.cjs/.jsx/.ts/.mts/.cts/.tsx file",
    required_inputs: ["bound JS/TS sources", "CDAS lexicon and envelope declarations"], execution_requirements: [IN_PROCESS],
    completion_criteria: "cdas.dataflow.v1 validates, is bound to the review's binding, and its node.dataflow ledger entry analyzed at least one module",
    output_format: "cdas.dataflow.v1", failure_reason_codes: SOURCE_FAILURES,
    scope_limitations: ["no type checker: receiver types, overloads and package code are not resolved", "no third-party rule engines (Semgrep, CodeQL)", "no runtime confirmation of paths"],
  },
  {
    analysis_id: "cdas.source.python-structure", analysis_class: "SOURCE_CODE", source_level: "A", implementation: "cdas.repo-intel.python@stage-5", version: "cdas.python_analysis.v1", gate: "GateS_SourceAnalysis",
    method: "Hash-locked Tree-sitter parse of Python sources with module/class/function/import/decorator structure and risky-call observations (dynamic execution, process execution, unsafe deserialization/parsers, file access)",
    subject_types: ["implementation source"], languages: ["python"], applicability_rule: "at least one bound in-scope .py/.pyi/.pyw/.ipynb file",
    required_inputs: ["bound Python sources", "hash-locked tree-sitter-python grammar"], execution_requirements: [IN_PROCESS],
    completion_criteria: "cdas.python_analysis.v1 validates, the parser loaded, at least one file parsed, and structure extraction and call observation ran (syntax validation alone does not complete it)",
    output_format: "cdas.python_analysis.v1", failure_reason_codes: SOURCE_FAILURES,
    scope_limitations: ["no import resolution, call graph, framework semantics or dataflow", "call observations are syntax candidates, not confirmed findings", "notebook cells are not parsed"],
  },
  {
    analysis_id: "cdas.source.csharp-syntax", analysis_class: "SOURCE_CODE", source_level: "A", implementation: "cdas.roslyn-syntax (repo-intel inventory)", version: "cdas.inventory.csharp.v1", gate: "GateS_SourceAnalysis",
    method: "Roslyn syntax-only analysis of C# sources: attribute/Minimal-API/SignalR/gRPC endpoints, §34.9 value candidates, interop (P/Invoke, unsafe) sites and CDAS C# rules",
    subject_types: ["implementation source"], languages: ["csharp"], applicability_rule: "at least one bound in-scope .cs file",
    required_inputs: ["bound C# sources", "CDAS Roslyn syntax helper"], execution_requirements: [`${IN_PROCESS} (CDAS-owned Roslyn helper process; no restore, build or repository MSBuild)`],
    completion_criteria: "the helper ran, at least one C# file was parsed, and endpoint, value or interop analysis examined it",
    output_format: "cdas inventory csharp facts + coverage ledger", failure_reason_codes: SOURCE_FAILURES,
    scope_limitations: ["no semantic model: type binding, overloads and cross-assembly constants are not resolved", "no C# source-to-sink dataflow", "Razor views are not analyzed"],
  },
  {
    analysis_id: "cdas.source.cpp-structure", analysis_class: "SOURCE_CODE", source_level: "A", implementation: "cdas.repo-intel.cpp@stage-5b", version: "cdas.cpp_analysis.v1", gate: "GateS_SourceAnalysis",
    method: "Hash-locked tree-sitter-cpp parse of C++ sources: route/handler registrations, risky-API observations, handler-local request-derived arguments and two CDAS rules (gets, strcpy literal overflow)",
    subject_types: ["implementation source"], languages: ["cpp", "c-or-cpp-header"], applicability_rule: "at least one bound in-scope C++ source or .h header",
    required_inputs: ["bound C++ sources", "hash-locked tree-sitter-cpp grammar"], execution_requirements: [IN_PROCESS],
    completion_criteria: "cdas.cpp_analysis.v1 validates, the parser loaded and at least one C++ file was parsed",
    output_format: "cdas.cpp_analysis.v1", failure_reason_codes: SOURCE_FAILURES,
    scope_limitations: ["no preprocessor: macros and #if branches are not evaluated", "no interprocedural dataflow, overloads or templates", "plain C sources are not parsed"],
  },
  {
    analysis_id: "cdas.support.python-syntax", analysis_class: "SOURCE_CODE", source_level: "B", implementation: "cdas.repo-intel.python@stage-5", version: "cdas.python_analysis.v1", gate: "GateS_SourceAnalysis",
    method: "Python syntax validation (parse errors per file), taken from the same parse as cdas.source.python-structure",
    subject_types: ["implementation source"], languages: ["python"], applicability_rule: "at least one bound in-scope Python file",
    required_inputs: ["bound Python sources"], execution_requirements: [IN_PROCESS], completion_criteria: "the parser loaded and at least one file was parsed",
    output_format: "cdas.python_analysis.v1 files[]", failure_reason_codes: SOURCE_FAILURES, scope_limitations: ["syntax only: never substantive analysis on its own"],
  },
  {
    analysis_id: "cdas.support.eslint", analysis_class: "SOURCE_CODE", source_level: "B", implementation: "cdas.node.eslint", version: "1", gate: "GateS_SourceAnalysis",
    method: "The reviewed repository's own ESLint with its flat config", subject_types: ["implementation source"], languages: ["javascript", "typescript"],
    applicability_rule: "at least one bound JS/TS file", required_inputs: ["repository node_modules/eslint", "repository eslint.config.*"],
    execution_requirements: ["executes repository code (its ESLint package and JavaScript config): only inside the Stage 8 sandbox, which Stage 11 does not provide"],
    completion_criteria: "a sandboxed run with validated JSON output for every bound target", output_format: "cdas.sensor_result.v1", failure_reason_codes: ["REPOSITORY_CODE_EXECUTION_REQUIRED"],
    scope_limitations: ["lint rules only: never substantive analysis on its own"],
  },
  {
    analysis_id: "cdas.support.tsc", analysis_class: "SOURCE_CODE", source_level: "B", implementation: "cdas.node.tsc", version: "1", gate: "GateS_SourceAnalysis",
    method: "The reviewed repository's own TypeScript compiler (noEmit)", subject_types: ["implementation source"], languages: ["typescript"],
    applicability_rule: "at least one bound TypeScript file", required_inputs: ["repository node_modules/typescript", "repository tsconfig"],
    execution_requirements: ["executes repository code (its TypeScript package): only inside the Stage 8 sandbox, which Stage 11 does not provide"],
    completion_criteria: "a sandboxed run with validated output for every bound target", output_format: "cdas.sensor_result.v1", failure_reason_codes: ["REPOSITORY_CODE_EXECUTION_REQUIRED"],
    scope_limitations: ["type errors only: never substantive analysis on its own"],
  },
  ...([
    ["cdas.secrets.gitleaks", "SECRETS", "gitleaks", "GateB_Secrets", "Secret detection with the CDAS-pinned gitleaks ruleset (repository config overridden)", "every bound file outside dependency trees", "always (every review)"],
    ["cdas.vuln.trivy", "DEPENDENCY_VULNERABILITY", "trivy", "GateC_Vulnerabilities", "Known-vulnerability lookup of lockfile packages against a current Trivy database", "lockfiles and manifests trivy supports", "always (reports what it parses)"],
    ["cdas.vuln.osv-scanner", "DEPENDENCY_VULNERABILITY", "osv-scanner", "GateC_Vulnerabilities", "Known-vulnerability lookup of lockfile packages against a current OSV database (offline)", "lockfiles osv-scanner supports", "always (reports what it parses)"],
    ["cdas.vuln.dependency-check", "DEPENDENCY_VULNERABILITY", "dependency-check", "GateC_Vulnerabilities", "Known-vulnerability (CPE/NVD) lookup against a current NVD database", "lockfiles and packages dependency-check supports", "always (reports what it parses)"],
    ["cdas.ci.zizmor", "CI_WORKFLOW", "zizmor", "GateE_CIPosture", "Offline GitHub Actions workflow audits (API-dependent audits are reported per audit)", "GitHub Actions workflow files", "at least one .github/workflows/*.yml|yaml file"],
  ] as const).map(([id, cls, tool, gate, method, subjects, rule]): AnalysisRegistration => ({
    analysis_id: id, analysis_class: cls, source_level: null, implementation: tool, version: "catalog pin", gate, method,
    subject_types: [subjects], languages: ["*"], applicability_rule: rule, required_inputs: cls === "DEPENDENCY_VULNERABILITY" ? ["bound tree", "current vulnerability database"] : ["bound tree"],
    execution_requirements: [SCANNER_SANDBOX], completion_criteria: "expected exit code, output of the expected schema, cleanup verified, execution record intact and bound to the reviewed source",
    output_format: `${tool} JSON`, failure_reason_codes: [...SCANNER_FAILURES, ...(cls === "DEPENDENCY_VULNERABILITY" ? ["DATABASE_STALE", "DATABASE_UNAVAILABLE"] : []),
      ...((SOURCE_CHECKED_SCANNERS as readonly string[]).includes(tool) ? SOURCE_PROVENANCE_FAILURES : [])],
    scope_limitations: cls === "DEPENDENCY_VULNERABILITY" ? ["known (published) vulnerabilities only; no reachability"] : [],
  })),
  {
    analysis_id: "cdas.ci.scorecard", analysis_class: "CI_POSTURE", source_level: null, implementation: "scorecard", version: "catalog pin", gate: "GateE_CIPosture",
    method: "OpenSSF Scorecard repository posture checks", subject_types: ["repository"], languages: ["*"], applicability_rule: "always (every review)",
    required_inputs: ["verified scorecard binary", "an offline verification of each check"], execution_requirements: [SCANNER_SANDBOX],
    completion_criteria: "a local scorecard run of offline-verified checks", output_format: "scorecard JSON", failure_reason_codes: ["SCORECARD_NOT_EXECUTED", "BLOCKED_CATALOG_UNVERIFIED"],
    scope_limitations: ["no check is verified for offline use yet: Stage 11 does not execute scorecard"],
  },
  {
    analysis_id: "cdas.native.supply-chain", analysis_class: "NATIVE_SUPPLY_CHAIN", source_level: null, implementation: "cdas.native.supply_chain", version: "1", gate: "GateD_NativeCoverage",
    method: "Inventory of native dependency acquisition (vcpkg, Conan, FetchContent, submodules) and hardening-flag observations", subject_types: ["native build configuration"], languages: ["c", "cpp"],
    applicability_rule: "at least one native build configuration (vcpkg.json, conanfile.*, conan.lock, CMakeLists.txt, compile_commands.json, .gitmodules)",
    required_inputs: ["native build configurations"], execution_requirements: ["registered Stage 11 sensor; the review does not execute it"],
    completion_criteria: "a run with validated output", output_format: "cdas.sensor_result.v1", failure_reason_codes: ["EXECUTION_NOT_INTEGRATED"],
    scope_limitations: ["not native code analysis: Gate D native analysis has no registered analyzer"],
  },
]);

export function analysisRegistration(id: string): AnalysisRegistration | undefined {
  return STAGE11_ANALYSIS_REGISTRY.find((r) => r.analysis_id === id);
}

export interface AnalysisFinding {
  /** FINDING: a validated rule result; OBSERVATION: a reported candidate (never a confirmed finding). */
  kind: "FINDING" | "OBSERVATION";
  rule_id: string;
  status: string;
  origin_class: "production" | "test";
  path: string;
  line: number | null;
  message: string;
}

export interface AnalysisBindingCheck {
  subject_hash: string;
  binding_hash: string;
  files: number;
  /** Every file the analysis read is one of the review's bound files with the same SHA-256. */
  bound_to_review: boolean;
  problems: string[];
}

export interface AnalysisInventoryEntry {
  analysis_id: string;
  analysis_class: AnalysisClass;
  source_level: "A" | "B" | null;
  implementation: string;
  version: string;
  gate: AnalysisGate;
  /** UNKNOWN: discovery failed, so applicability could not be decided (never reported NOT_APPLICABLE). */
  applicability: "APPLICABLE" | "NOT_APPLICABLE" | "UNKNOWN";
  status: AnalysisStatus;
  /** The registered completion criteria were met (with validated, source-bound output). */
  completed: boolean;
  reason_code: string | null;
  summary: string;
  scope: {
    examined: number;
    examined_units: string[];
    not_examined: Array<{ unit: string; reason: string }>;
    /** Parts of the examined scope whose conclusion stays open (unresolved origins, parse errors, unexpanded macros, ...). */
    inconclusive: Array<{ part: string; reason: string; units: number }>;
    /** Lists are capped at MAX_LISTED; the counts are always complete. */
    not_examined_total: number;
    truncated: boolean;
  };
  /** The registered scope limitations (what the analysis cannot examine even when it completes). */
  limitations: string[];
  /** hashJson of the analysis output: a stable reference to the full result. null when nothing was produced. */
  result_sha256: string | null;
  binding: AnalysisBindingCheck | null;
  findings: AnalysisFinding[];
  findings_total: number;
}

const MAX_LISTED = 200;
const cap = <T>(xs: T[]): T[] => xs.slice(0, MAX_LISTED);

/** Every file the analysis binding names must be one of the review's bound files, unchanged. */
export function checkAnalysisBinding(binding: SourceBinding, reviewFiles: readonly BoundFile[]): AnalysisBindingCheck {
  const bound = new Map(reviewFiles.map((f) => [f.path, f.sha256]));
  const problems: string[] = [];
  for (const f of binding.files) {
    const h = bound.get(f.path);
    if (h === undefined) problems.push(`${f.path}: read by the analysis but not in the review's bound tree`);
    else if (h !== f.sha256) problems.push(`${f.path}: analysed content ${f.sha256} differs from the bound ${h}`);
  }
  return { subject_hash: binding.subject_hash, binding_hash: bindingHash(binding), files: binding.files.length, bound_to_review: problems.length === 0,
    problems: problems.length > 10 ? [...problems.slice(0, 10), `... ${problems.length - 10} more`] : problems };
}

type LedgerEntry = { analysis_id: string; status: string; reason: string; units: string[] };

function entry(id: string, fields: Partial<AnalysisInventoryEntry> & Pick<AnalysisInventoryEntry, "applicability" | "status" | "completed" | "summary">): AnalysisInventoryEntry {
  const reg = analysisRegistration(id);
  if (reg === undefined) throw new Error(`analysis '${id}' is not in the Stage 11 analysis registry`);
  const notExamined = fields.scope?.not_examined ?? [];
  return {
    analysis_id: id, analysis_class: reg.analysis_class, source_level: reg.source_level, implementation: reg.implementation, version: reg.version, gate: reg.gate,
    reason_code: null, result_sha256: null, binding: null, findings: [], findings_total: fields.findings?.length ?? 0,
    limitations: [...reg.scope_limitations],
    ...fields,
    scope: {
      examined: fields.scope?.examined ?? 0, examined_units: cap(fields.scope?.examined_units ?? []), not_examined: cap(notExamined),
      inconclusive: fields.scope?.inconclusive ?? [], not_examined_total: notExamined.length,
      truncated: notExamined.length > MAX_LISTED || (fields.scope?.examined_units?.length ?? 0) > MAX_LISTED || (fields.findings?.length ?? 0) > MAX_LISTED,
    },
    ...(fields.findings !== undefined ? { findings: cap(fields.findings), findings_total: fields.findings.length } : {}),
  };
}

const inconclusiveParts = (ledger: readonly LedgerEntry[], match: (id: string) => boolean): AnalysisInventoryEntry["scope"]["inconclusive"] =>
  ledger.filter((a) => match(a.analysis_id) && a.status === "INCONCLUSIVE").map((a) => ({ part: a.analysis_id, reason: a.reason, units: a.units.length }));

/** The status of a completed analysis: FAIL on a validated production rule failure, INCONCLUSIVE when part of its scope stays open. */
function completedStatus(findings: AnalysisFinding[], notExamined: number, inconclusive: number): AnalysisStatus {
  if (findings.some((f) => f.kind === "FINDING" && f.status === "FAIL" && f.origin_class === "production")) return "FAIL";
  return notExamined > 0 || inconclusive > 0 ? "INCONCLUSIVE" : "PASS";
}

const SOURCE_IDS = ["cdas.source.node-dataflow", "cdas.source.python-structure", "cdas.source.csharp-syntax", "cdas.source.cpp-structure", "cdas.support.python-syntax", "cdas.support.eslint", "cdas.support.tsc"] as const;

/**
 * The source-analysis inventory entries of one review. `raw` is the shared-binding run (runReviewSourceAnalyses) or the error that
 * stopped its inventory; `reviewFiles` the review's bound tree, against which every analysis binding is checked.
 */
export function assessSourceAnalyses(raw: ReviewSourceAnalyses | { error: string }, reviewFiles: readonly BoundFile[]): AnalysisInventoryEntry[] {
  if ("error" in raw)
    return SOURCE_IDS.map((id) => entry(id, { applicability: "UNKNOWN", status: "NOT_PERFORMED", completed: false, reason_code: "INVENTORY_FAILED",
      summary: `Source inventory failed, so applicability is unknown and nothing was analysed: ${raw.error}` }));

  const binding = checkAnalysisBinding(raw.binding, reviewFiles);
  const bindingProblem = binding.bound_to_review ? null : `analysis binding does not match the review's bound tree: ${binding.problems.join("; ")}`;
  const ledger: LedgerEntry[] = raw.inventory_analyses;
  const files = (langs: readonly string[]): string[] => raw.files.filter((f) => f.language !== null && langs.includes(f.language)).map((f) => f.path);
  const notApplicable = (id: string, what: string): AnalysisInventoryEntry =>
    entry(id, { applicability: "NOT_APPLICABLE", status: "NOT_APPLICABLE", completed: false, reason_code: "NOT_APPLICABLE_TO_TARGET", summary: `No ${what} in the bound tree` });
  const failed = (id: string, code: string, summary: string, examinedNot: string[], extra: Partial<AnalysisInventoryEntry> = {}): AnalysisInventoryEntry =>
    entry(id, { applicability: "APPLICABLE", status: "NOT_PERFORMED", completed: false, reason_code: code, summary, binding,
      scope: { examined: 0, examined_units: [], not_examined: examinedNot.map((unit) => ({ unit, reason: summary })), inconclusive: [], not_examined_total: 0, truncated: false }, ...extra });
  const out: AnalysisInventoryEntry[] = [];

  // Node/JS/TS dataflow (Level A).
  const nodeFiles = files(["javascript", "typescript"]);
  if (raw.dataflow.kind === "NOT_APPLICABLE") out.push(notApplicable("cdas.source.node-dataflow", "JavaScript/TypeScript source"));
  else if (raw.dataflow.kind === "ERROR") out.push(failed("cdas.source.node-dataflow", "ANALYZER_ERROR", `Dataflow analyzer failed: ${raw.dataflow.error}`, nodeFiles));
  else {
    const df = raw.dataflow.value;
    const main = df.analyses.find((a) => a.analysis_id === "node.dataflow");
    const examined = main !== undefined && (main.status === "PERFORMED" || main.status === "PARTIAL") ? main.units : [];
    const findings: AnalysisFinding[] = df.rules.filter((r) => r.status === "FAIL" || r.status === "INCONCLUSIVE").map((r) => ({
      kind: "FINDING", rule_id: r.rule_id, status: r.status, origin_class: r.origin_class, path: r.location.path, line: r.location.line, message: r.message }));
    const seen = new Set(examined);
    const notExamined = nodeFiles.filter((p) => !seen.has(p)).map((unit) => ({ unit, reason: "not a module of the analysed module graph" }));
    const inconclusive = inconclusiveParts(df.analyses, (id) => id.startsWith("node.dataflow"));
    if (df.rules.some((r) => r.status === "INCONCLUSIVE" && r.origin_class === "production"))
      inconclusive.push({ part: "flow-rules", reason: "flow rules that could not be decided statically", units: df.summary.rule_inconclusive });
    const validated = df.binding.subject_hash === raw.binding.subject_hash;
    const completed = examined.length > 0 && validated && bindingProblem === null;
    out.push(completed
      ? entry("cdas.source.node-dataflow", { applicability: "APPLICABLE", status: completedStatus(findings, notExamined.length, inconclusive.length), completed, binding, result_sha256: raw.dataflow.sha256,
          summary: `Syntax-only dataflow over ${examined.length} module(s): ${df.summary.flows} sink flow(s), ${df.summary.rule_fail} production rule FAIL, ${df.summary.rule_inconclusive} INCONCLUSIVE (not type-resolved or semantic analysis)`,
          scope: { examined: examined.length, examined_units: examined, not_examined: notExamined, inconclusive, not_examined_total: 0, truncated: false }, findings })
      : failed("cdas.source.node-dataflow", bindingProblem !== null || !validated ? "SOURCE_BINDING_MISMATCH" : "NO_UNIT_ANALYZED",
          bindingProblem ?? (!validated ? "dataflow result is bound to a different subject than the review" : `no module was analysed: ${main?.reason ?? "node.dataflow ledger entry missing"}`), nodeFiles,
          { result_sha256: raw.dataflow.sha256 }));
  }

  // Python structure (Level A) and syntax (Level B), one parse.
  const pyFiles = files(["python"]);
  if (raw.python.kind === "NOT_APPLICABLE") {
    out.push(notApplicable("cdas.source.python-structure", "Python source"), notApplicable("cdas.support.python-syntax", "Python source"));
  } else if (raw.python.kind === "ERROR") {
    out.push(failed("cdas.source.python-structure", "ANALYZER_ERROR", `Python analyzer failed: ${raw.python.error}`, pyFiles),
      failed("cdas.support.python-syntax", "ANALYZER_ERROR", `Python analyzer failed: ${raw.python.error}`, pyFiles));
  } else {
    const py = raw.python.value;
    const parsed = py.files.filter((f) => f.status !== "NOT_PARSED");
    const notExamined = py.files.filter((f) => f.status === "NOT_PARSED").map((f) => ({ unit: f.path, reason: f.reason ?? "not parsed" }));
    const withErrors = py.files.filter((f) => f.status === "PARSED_WITH_ERRORS");
    const structure = py.analyses.find((a) => a.analysis_id === "python.syntax-structure");
    const calls = py.analyses.find((a) => a.analysis_id === "python.call-observations");
    const validated = py.binding.subject_hash === raw.binding.subject_hash;
    const parserLoaded = py.parser !== null;
    const structured = parserLoaded && parsed.length > 0 && structure !== undefined && structure.status !== "NOT_PERFORMED" && calls !== undefined && calls.status !== "NOT_PERFORMED";
    const inconclusive = withErrors.length ? [{ part: "python.parse-errors", reason: "files parsed with syntax errors: structure in error regions may be missing", units: withErrors.length }] : [];
    const observations: AnalysisFinding[] = py.call_observations.map((o) => ({ kind: "OBSERVATION", rule_id: `python.${o.category}`, status: "OBSERVATION",
      origin_class: py.files.find((f) => f.path === o.location.path)?.origin ?? "production", path: o.location.path, line: o.location.line, message: `${o.callee} (${o.resolution})` }));
    const code = bindingProblem !== null || !validated ? "SOURCE_BINDING_MISMATCH" : !parserLoaded ? "PARSER_UNAVAILABLE" : "NO_UNIT_ANALYZED";
    const why = bindingProblem ?? (!validated ? "Python result is bound to a different subject than the review" : !parserLoaded ? `parser unavailable: ${py.gate.blockers[0] ?? "not loaded"}` : "no Python file was parsed");
    const ok = validated && bindingProblem === null;
    out.push(structured && ok
      ? entry("cdas.source.python-structure", { applicability: "APPLICABLE", status: completedStatus([], notExamined.length, inconclusive.length), completed: true, binding, result_sha256: raw.python.sha256,
          summary: `Syntax and structure of ${parsed.length} Python file(s): ${py.structures.length} structure record(s), ${py.call_observations.length} risky-call observation(s) (syntax candidates, not confirmed findings; no dataflow or semantics)`,
          scope: { examined: parsed.length, examined_units: parsed.map((f) => f.path), not_examined: notExamined, inconclusive, not_examined_total: 0, truncated: false }, findings: observations })
      : failed("cdas.source.python-structure", code, structured ? why : parsed.length > 0 && ok ? "structure extraction or call observation did not run: syntax validation alone does not complete it" : why, pyFiles, { result_sha256: raw.python.sha256 }));
    out.push(parserLoaded && parsed.length > 0 && ok
      ? entry("cdas.support.python-syntax", { applicability: "APPLICABLE", status: notExamined.length || withErrors.length ? "INCONCLUSIVE" : "PASS", completed: true, binding, result_sha256: raw.python.sha256,
          summary: `${parsed.length - withErrors.length} Python file(s) parsed without syntax errors, ${withErrors.length} with errors, ${notExamined.length} not parsed (supporting check only)`,
          scope: { examined: parsed.length, examined_units: parsed.map((f) => f.path), not_examined: notExamined, inconclusive, not_examined_total: 0, truncated: false } })
      : failed("cdas.support.python-syntax", code, why, pyFiles, { result_sha256: raw.python.sha256 }));
  }

  // C# syntax (Level A): facts from the inventory's Roslyn helper.
  const csFiles = files(["csharp"]);
  if (csFiles.length === 0) out.push(notApplicable("cdas.source.csharp-syntax", "C# source"));
  else {
    const cs = raw.csharp;
    const parts = ledger.filter((a) => ["csharp.endpoints", "csharp.values", "csharp.interop"].includes(a.analysis_id));
    const ran = cs !== null && cs.files.length > 0 && parts.some((a) => (a.status === "PERFORMED" || a.status === "PARTIAL") && a.units.length > 0);
    if (!ran || bindingProblem !== null) {
      const why = bindingProblem ?? (parts.find((a) => a.status === "NOT_PERFORMED")?.reason ?? "the C# syntax helper produced no facts");
      out.push(failed("cdas.source.csharp-syntax", bindingProblem !== null ? "SOURCE_BINDING_MISMATCH" : "PARSER_UNAVAILABLE", why, csFiles, { result_sha256: raw.inventory_sha256 }));
    } else {
      const seen = new Set(cs.files.map((f) => f.path));
      const notExamined = csFiles.filter((p) => !seen.has(p)).map((unit) => ({ unit, reason: "not analysed by the C# syntax helper" }));
      const inconclusive = inconclusiveParts(ledger, (id) => id.startsWith("csharp."));
      for (const a of ledger) if (a.analysis_id.startsWith("csharp.rule.")) inconclusive.push({ part: a.analysis_id, reason: a.reason, units: a.units.length });
      const findings: AnalysisFinding[] = cs.rules.filter((r) => r.status === "FAIL").map((r) => ({
        kind: "FINDING", rule_id: r.rule_id, status: r.status, origin_class: r.origin, path: r.location.path, line: r.location.line, message: r.message }));
      const fails = cs.rule_summary.reduce((n, s) => n + s.fail, 0);
      out.push(entry("cdas.source.csharp-syntax", { applicability: "APPLICABLE", status: completedStatus(findings, notExamined.length, inconclusive.length), completed: true, binding, result_sha256: raw.inventory_sha256,
        summary: `Roslyn syntax-only analysis of ${cs.files.length} C# file(s): endpoints, value candidates, ${cs.interop.length} interop site(s), ${fails} production rule FAIL (no semantic model or dataflow)`,
        scope: { examined: cs.files.length, examined_units: cs.files.map((f) => f.path), not_examined: notExamined, inconclusive, not_examined_total: 0, truncated: false }, findings }));
    }
  }

  // C++ structure (Level A).
  const cppFiles = files(["cpp", "c-or-cpp-header"]);
  if (raw.cpp.kind === "NOT_APPLICABLE") out.push(notApplicable("cdas.source.cpp-structure", "C++ source"));
  else if (raw.cpp.kind === "ERROR") out.push(failed("cdas.source.cpp-structure", "ANALYZER_ERROR", `C++ analyzer failed: ${raw.cpp.error}`, cppFiles));
  else {
    const cpp = raw.cpp.value;
    const parsed = cpp.files.filter((f) => f.status !== "NOT_PARSED");
    const validated = cpp.binding.subject_hash === raw.binding.subject_hash;
    if (cpp.cdas.parser === null || parsed.length === 0 || !validated || bindingProblem !== null) {
      const parse = cpp.analyses.find((a) => a.analysis_id === "cpp.syntax.parse");
      out.push(failed("cdas.source.cpp-structure", bindingProblem !== null || !validated ? "SOURCE_BINDING_MISMATCH" : cpp.cdas.parser === null ? "PARSER_UNAVAILABLE" : "NO_UNIT_ANALYZED",
        bindingProblem ?? (!validated ? "C++ result is bound to a different subject than the review" : parse?.reason ?? "no C++ file was parsed"), cppFiles, { result_sha256: raw.cpp.sha256 }));
    } else {
      const notExamined = cpp.files.filter((f) => f.status === "NOT_PARSED").map((f) => ({ unit: f.path, reason: "not parsed" }));
      const inconclusive = inconclusiveParts(cpp.analyses, (id) => id.startsWith("cpp."));
      const withErrors = cpp.files.filter((f) => f.status === "PARSED_WITH_ERRORS");
      if (withErrors.length) inconclusive.push({ part: "cpp.parse-errors", reason: "files parsed with syntax errors: facts in error regions may be missing", units: withErrors.length });
      const findings: AnalysisFinding[] = cpp.rules.map((r) => ({ kind: "FINDING", rule_id: r.rule_id, status: r.status, origin_class: r.origin_class, path: r.location.path, line: r.location.line, message: r.message }));
      out.push(entry("cdas.source.cpp-structure", { applicability: "APPLICABLE", status: completedStatus(findings, notExamined.length, inconclusive.length), completed: true, binding, result_sha256: raw.cpp.sha256,
        summary: `Syntax-only analysis of ${parsed.length} C++ file(s): ${cpp.routes.length} route registration(s), ${cpp.observations.length} risky-API observation(s), ${cpp.rules.filter((r) => r.status === "FAIL").length} rule FAIL (no preprocessing or interprocedural analysis)`,
        scope: { examined: parsed.length, examined_units: parsed.map((f) => f.path), not_examined: notExamined, inconclusive, not_examined_total: 0, truncated: false }, findings }));
    }
  }

  // ESLint / tsc (Level B): they execute repository code, which Stage 11 never does outside the Stage 8 sandbox.
  const tsFiles = files(["typescript"]);
  for (const [id, fs, what] of [["cdas.support.eslint", nodeFiles, "ESLint"], ["cdas.support.tsc", tsFiles, "tsc"]] as const) {
    if (fs.length === 0) out.push(notApplicable(id, id === "cdas.support.tsc" ? "TypeScript source" : "JavaScript/TypeScript source"));
    else out.push(failed(id, "REPOSITORY_CODE_EXECUTION_REQUIRED",
      `${what} runs the reviewed repository's own package and configuration (repository code); Stage 11 does not execute repository code, so it was not run`, fs));
  }
  return out;
}

/** Recognized code that no registered analysis examines (reported as unexamined, never as covered by another analysis). */
const UNANALYSED_EXT: Record<string, string> = {
  go: "Go", java: "Java", kt: "Kotlin", kts: "Kotlin", scala: "Scala", groovy: "Groovy", rs: "Rust", rb: "Ruby", php: "PHP", swift: "Swift", m: "Objective-C", mm: "Objective-C++",
  dart: "Dart", lua: "Lua", pl: "Perl", pm: "Perl", sh: "Shell", bash: "Shell", ps1: "PowerShell", psm1: "PowerShell", vb: "Visual Basic", fs: "F#", fsx: "F#", ex: "Elixir",
  exs: "Elixir", erl: "Erlang", hs: "Haskell", clj: "Clojure", r: "R", jl: "Julia", vue: "Vue", svelte: "Svelte", sql: "SQL", zig: "Zig", nim: "Nim", sol: "Solidity",
};
const UNANALYSED_LANG: Record<string, string> = { "csharp-razor": "Razor views", c: "plain C", graphql: "GraphQL", protobuf: "Protocol Buffers" };

export interface UnexaminedSource { language: string; files: number; examples: string[]; reason: string }

export function unexaminedSource(raw: ReviewSourceAnalyses | { error: string }): UnexaminedSource[] {
  if ("error" in raw) return [];
  const groups = new Map<string, string[]>();
  for (const f of raw.files) {
    const ext = f.path.includes(".") ? f.path.slice(f.path.lastIndexOf(".") + 1).toLowerCase() : "";
    const lang = f.language !== null ? UNANALYSED_LANG[f.language] : f.path.slice(f.path.lastIndexOf("/") + 1).includes(".") ? UNANALYSED_EXT[ext] : undefined;
    if (lang !== undefined) groups.set(lang, [...(groups.get(lang) ?? []), f.path]);
  }
  return [...groups.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([language, paths]) => ({
    language, files: paths.length, examples: paths.slice(0, 10), reason: `no registered Stage 11 analysis examines ${language} code: it is unexamined, not covered by another analysis` }));
}
