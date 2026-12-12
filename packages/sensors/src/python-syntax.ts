import { hashJson } from "@cdas/core";
import { createFinding, resolveSeverity, type Finding, type SeverityOverride, type Severity } from "@cdas/findings";
import {
  analyzePythonSources, classifyFile, FILE_CLASSIFIER_VERSION, loadPythonParser, refineByContent, testEvidence,
  type PythonAnalysis, type PythonParserLoad, type PythonSourceFile,
} from "@cdas/repo-intel";
import { REVIEW_MODES, type SourceBinding } from "@cdas/store";
import type { InProcessAnalysis, InProcessAnalyzer, InProcessAnalyzerInput, SensorRegistry } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type InProcessSensorManifest, type Observation, type SensorResult } from "./schemas.js";
import { assessResult } from "./sensor.js";

/**
 * Stage 5 Python syntax analysis as a registered IN_PROCESS sensor (python-stage-audit.md item 3, pyinstalls.txt §1).
 * The existing Tree-sitter analyzer is called directly: it reads bound source text and executes no repository code.
 * Its call observations are raw syntax candidates; `pythonFindings` turns them into findings in the lowest state
 * (`observed`, E1 static evidence) and nothing here ever promotes them.
 */

export const PYTHON_SYNTAX_SENSOR = "cdas.python.syntax";
export const PYTHON_ANALYZER_ID = "cdas.repo-intel.python";
/** Bump whenever unit selection, observation mapping or analyzer behaviour changes (invalidates manifest-bound evidence). */
export const PYTHON_ANALYZER_VERSION = `stage-5.1+classifier-${FILE_CLASSIFIER_VERSION}`;

type Category = PythonAnalysis["call_observations"][number]["category"];
/** CDAS rule per observation category; declared severities are user decisions (2026-10-21), overridable by policy. */
export const PYTHON_CALL_RULES: Readonly<Record<Category, { rule_id: string; severity: Severity }>> = Object.freeze({
  "dynamic-execution": { rule_id: "CDAS-PY-DYNEXEC-001", severity: "high" },
  "process-execution": { rule_id: "CDAS-PY-PROCEXEC-001", severity: "high" },
  "unsafe-deserialization": { rule_id: "CDAS-PY-DESER-001", severity: "high" },
  "unsafe-parser": { rule_id: "CDAS-PY-PARSER-001", severity: "medium" },
  "file-access": { rule_id: "CDAS-PY-FILEACCESS-001", severity: "low" },
});

export const PYTHON_SYNTAX_MANIFEST: InProcessSensorManifest = Object.freeze({
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: PYTHON_SYNTAX_SENSOR,
  version: "1",
  kind: "deterministic",
  description: "Stage 5 Python syntax/structure analysis (hash-locked Tree-sitter grammar, in-process; no repository code runs). Call observations are raw, unverified candidates; semantics, reachability and data flow are NOT_PERFORMED, so this sensor never establishes PASS.",
  rule_ids: Object.values(PYTHON_CALL_RULES).map((r) => r.rule_id).sort(),
  evidence_kind: "static",
  execution: { kind: "IN_PROCESS", analyzer: PYTHON_ANALYZER_ID },
  // Every bound file is a candidate: extension-less shebang scripts are Python only by content.
  applies_to: { include: ["**"], exclude: ["**/node_modules/**"] },
  allowed_modes: [...REVIEW_MODES],
  required: true,
  // Observations are warnings: a syntax candidate is not a violation, so it can never turn the sensor FAIL by itself.
  fail_on: "error",
}) as InProcessSensorManifest;

const isPython = (path: string, head: () => string | null): boolean => {
  const f = classifyFile(path);
  if (f.language === "python") return true;
  return f.language === null && refineByContent(f, head()).language === "python";
};

export interface PythonAnalyzerOptions {
  /** Parser loader (tests inject failures); default: the hash-locked Tree-sitter Python grammar. */
  loadParser?: () => Promise<PythonParserLoad>;
  maxFileBytes?: number;
}

export function pythonSyntaxAnalyzer(opts: PythonAnalyzerOptions = {}): InProcessAnalyzer {
  const load = opts.loadParser ?? (() => loadPythonParser());
  return {
    analyzer_id: PYTHON_ANALYZER_ID,
    version: PYTHON_ANALYZER_VERSION,
    select: (candidates, readHead) => candidates.filter((p) => isPython(p, () => readHead(p))),
    async analyze(input: InProcessAnalyzerInput): Promise<InProcessAnalysis> {
      const trust: string[] = [];
      const coverage: string[] = [];
      const digests = new Map<string, string>();
      const targets: string[] = [];
      const sources: PythonSourceFile[] = [];
      for (const p of input.candidates) {
        const ext = classifyFile(p);
        let text: string | null = null;
        if (ext.language === null) {
          // Content classification reads through the verified reader, so the decision rests on bound bytes.
          const r = input.read(p);
          if (!r.ok) { if (r.reason.startsWith("stale input")) trust.push(r.reason); continue; }
          if (refineByContent(ext, r.text).language !== "python") continue;
          text = r.text;
          digests.set(p, r.sha256);
        } else if (ext.language !== "python") continue;
        if (input.signal.aborted) return { kind: "ANALYZED", targets, identity: {}, trust: ["cancelled"], coverage, observations: [] };
        targets.push(p);
        const origin = testEvidence(p) !== null ? "test" : "production";
        if (/\.ipynb$/i.test(p)) { coverage.push(`${p}: skipped: Jupyter notebook JSON/cell extraction is NOT_PERFORMED`); continue; }
        if (text === null) {
          const r = input.read(p);
          if (!r.ok) { (r.reason.startsWith("stale input") ? trust : coverage).push(`${p}: skipped: ${r.reason}`); continue; }
          text = r.text;
          digests.set(p, r.sha256);
        }
        sources.push({ path: p, text, origin });
      }
      if (targets.length === 0 && trust.length === 0) return { kind: "NOT_APPLICABLE", reasons: ["no bound file is Python source"] };
      const loaded = await load();
      if (!loaded.ok) return { kind: "NOT_PERFORMED", reasons: [`Python parser unavailable: ${loaded.reason}`], identity: { classifier_version: String(FILE_CLASSIFIER_VERSION) } };
      const analysis = analyzePythonSources({
        files: sources, parser: loaded.parser, parserUnavailableReason: null,
        binding: { subject_hash: input.subject_hash, binding_hash: input.binding_hash },
        ...(opts.maxFileBytes === undefined ? {} : { maxFileBytes: opts.maxFileBytes }),
      });
      const p = analysis.parser!;
      const identity = {
        classifier_version: String(FILE_CLASSIFIER_VERSION), grammar: p.grammar, grammar_version: p.grammar_version,
        grammar_sha256: p.grammar_sha256, abi: String(p.abi), runtime: p.runtime, runtime_version: p.runtime_version,
      };
      for (const f of analysis.files) if (f.status !== "PARSED") coverage.push(`${f.path}: ${f.status}${f.reason ? `: ${f.reason}` : ""}`);
      for (const a of analysis.analyses) if (a.status !== "PERFORMED") coverage.push(`${a.analysis_id}: ${a.status}: ${a.reason}`);
      const statusOf = new Map(analysis.files.map((f) => [f.path, f.status]));
      const observations: Observation[] = analysis.call_observations.map((o) => {
        const rule = PYTHON_CALL_RULES[o.category];
        const via = o.callee_text === o.callee ? "" : ` via ${o.callee_text}`;
        return {
          rule: `python.${o.category}`, severity: "warning",
          message: `${o.callee} call${via} (${o.resolution}); syntax candidate, not a confirmed finding`,
          location: { path: o.location.path, line: o.location.line, column: o.location.column },
          provenance: {
            sensor_id: PYTHON_SYNTAX_SENSOR, sensor_version: PYTHON_SYNTAX_MANIFEST.version,
            analyzer_id: PYTHON_ANALYZER_ID, analyzer_version: PYTHON_ANALYZER_VERSION,
            source_sha256: digests.get(o.location.path)!, cdas_rule_id: rule.rule_id, unit_status: statusOf.get(o.location.path) ?? "UNKNOWN",
            basis: `${o.evidence_basis} ${o.resolution} ${o.callee_text} -> ${o.callee}${o.enclosing_symbol ? ` in ${o.enclosing_symbol}` : ""}`,
            verification: "RAW_OBSERVATION",
          },
        };
      });
      return { kind: "ANALYZED", targets, identity, trust, coverage, observations };
    },
  };
}

/**
 * Findings from a Python sensor result. Each observation becomes one finding in state `observed` with one E1 static
 * evidence item: never higher, whatever the analyzer outcome. Results that are stale, not COMPLETED, or not from this
 * sensor produce no findings and say why in `refused`.
 */
export function pythonFindings(registry: SensorRegistry, r: SensorResult, current: SourceBinding, policy: readonly SeverityOverride[] = []): { findings: Finding[]; refused: string[] } {
  if (r.sensor_id !== PYTHON_SYNTAX_SENSOR) return { findings: [], refused: [`result is from ${r.sensor_id}, not ${PYTHON_SYNTAX_SENSOR}`] };
  if (r.containment !== "IN_PROCESS" || r.in_process === undefined) return { findings: [], refused: [`result has containment ${r.containment} and no in-process record`] };
  if (r.in_process.outcome !== "COMPLETED") return { findings: [], refused: [`analyzer outcome ${r.in_process.outcome}`] };
  const a = assessResult(registry, r, current);
  if (a.stale) return { findings: [], refused: a.reasons };
  const byRule = new Map(Object.values(PYTHON_CALL_RULES).map((x) => [x.rule_id, x.severity]));
  const findings: Finding[] = [];
  const refused: string[] = [];
  for (const o of r.observations) {
    const pv = o.provenance;
    const declared = pv === undefined ? undefined : byRule.get(pv.cdas_rule_id);
    if (pv === undefined || declared === undefined || o.location === null) { refused.push(`observation ${o.rule} at ${o.location?.path ?? "?"} lacks provenance, a known rule or a location`); continue; }
    const location = { path: o.location.path, line: o.location.line, column: o.location.column, symbol: null };
    const finding_id = `PY-${hashJson({ rule: pv.cdas_rule_id, location, basis: pv.basis, source: pv.source_sha256 }).slice(0, 24)}`;
    const provider = { tool: pv.analyzer_id, version: `${pv.analyzer_version}+${r.in_process.identity["grammar"] ?? "grammar"}@${r.in_process.identity["grammar_version"] ?? "unknown"}` };
    findings.push(createFinding({
      finding_id, rule_id: pv.cdas_rule_id, category: o.rule, class: "security",
      severity: resolveSeverity(pv.cdas_rule_id, declared, policy),
      subject_hash: r.subject_hash, commit: null, locations: [location], source: null, sink: null, path: null,
      expected: `no ${o.rule.replace(/^python\./, "")} call candidate (${pv.cdas_rule_id})`, observed: o.message, delta: null, reproduction: null,
      evidence: [{
        evidence_id: `${finding_id}.E1`, kind: "static", level: "E1", polarity: "supports",
        description: `raw in-process syntax observation (${pv.basis}); unit ${pv.unit_status}; source sha256 ${pv.source_sha256}; not verified`,
        artifact: null, location, provider,
      }],
      providers: [provider], spec_request_id: null,
    }, "observed", `raw ${pv.sensor_id}@${pv.sensor_version} observation; verification requires the finding model's own evidence transitions`));
  }
  findings.sort((x, y) => (x.finding_id < y.finding_id ? -1 : x.finding_id > y.finding_id ? 1 : 0));
  return { findings, refused };
}
