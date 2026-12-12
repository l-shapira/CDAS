/**
 * An analysis inventory for direct Gate tests (evaluateStage11Gates with a hand-built context): every registered analysis exactly once.
 * The baseline is a reviewed JS/TS tree: discovery and the Node dataflow completed (source-bound), every scanner completed, the other
 * source analyses do not apply, ESLint/tsc are NOT_PERFORMED (they would execute repository code) and scorecard is never executed.
 */
import { STAGE11_ANALYSIS_REGISTRY, type AnalysisInventoryEntry } from "../src/stage11-analyses.js";

const emptyScope = (): AnalysisInventoryEntry["scope"] => ({ examined: 0, examined_units: [], not_examined: [], inconclusive: [], not_examined_total: 0, truncated: false });

export function inventoryEntry(id: string, over: Partial<AnalysisInventoryEntry> = {}): AnalysisInventoryEntry {
  const r = STAGE11_ANALYSIS_REGISTRY.find((x) => x.analysis_id === id)!;
  const base: AnalysisInventoryEntry = {
    analysis_id: id, analysis_class: r.analysis_class, source_level: r.source_level, implementation: r.implementation, version: r.version, gate: r.gate,
    applicability: "APPLICABLE", status: "PASS", completed: true, reason_code: null, summary: `${id} (fixture)`, scope: emptyScope(), limitations: [...r.scope_limitations],
    result_sha256: null, binding: null, findings: [], findings_total: 0,
  };
  return { ...base, ...over };
}

const NA = { applicability: "NOT_APPLICABLE", status: "NOT_APPLICABLE", completed: false, reason_code: "NOT_APPLICABLE_TO_TARGET" } as const;
const NOT_RUN = (code: string) => ({ status: "NOT_PERFORMED", completed: false, reason_code: code }) as const;
export const BOUND = { subject_hash: "a".repeat(64), binding_hash: "b".repeat(64), files: 1, bound_to_review: true, problems: [] };

export function completedInventory(over: Record<string, Partial<AnalysisInventoryEntry>> = {}): AnalysisInventoryEntry[] {
  const defaults: Record<string, Partial<AnalysisInventoryEntry>> = {
    "cdas.source.node-dataflow": { result_sha256: "c".repeat(64), binding: BOUND, scope: { ...emptyScope(), examined: 1, examined_units: ["src/index.js"] } },
    "cdas.source.python-structure": NA, "cdas.source.csharp-syntax": NA, "cdas.source.cpp-structure": NA, "cdas.support.python-syntax": NA, "cdas.support.tsc": NA,
    "cdas.support.eslint": NOT_RUN("REPOSITORY_CODE_EXECUTION_REQUIRED"),
    "cdas.ci.scorecard": NOT_RUN("SCORECARD_NOT_EXECUTED"),
    "cdas.native.supply-chain": NA,
  };
  return STAGE11_ANALYSIS_REGISTRY.map((r) => inventoryEntry(r.analysis_id, { ...defaults[r.analysis_id], ...over[r.analysis_id] }));
}
