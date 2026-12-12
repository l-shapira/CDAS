import { hashJson, logSwallowed } from "@cdas/core";
import type { SourceBinding } from "@cdas/store";
import { dataflowFromInventory } from "./attack-graph.js";
import { cppAnalysisFromInventory } from "./cpp-run.js";
import type { CppParser } from "./cpp-parser.js";
import type { CppAnalysis } from "./cpp-schema.js";
import type { ClassifiedFile } from "./files.js";
import type { Dataflow } from "./flow-schema.js";
import { runInventory, type InventoryCapture, type RunInventoryOptions } from "./inventory.js";
import { pythonAnalysisFromInventory, type PythonAnalysis } from "./python-analysis.js";
import type { PythonParser } from "./python-parser.js";
import type { Inventory } from "./schemas.js";

/**
 * The source analyses a Stage 11 review runs, all from ONE inventory run, so every result is bound to the same binding (same files,
 * same hashes). Read-only and in-process: nothing in the reviewed repository is built, installed or executed (the C# facts come from
 * the inventory's CDAS-owned Roslyn syntax helper). The cdas_trace_dataflow / cdas_analyze_python / C++ tools keep their own entry points
 * (runDataflow, runPythonAnalysis, runCppAnalysis), which call the same *FromInventory functions.
 *
 * An analysis is run only when its language is present; an analyzer that throws is reported with its error, never dropped.
 */

export const REVIEW_SOURCES_SCHEMA = "cdas.review_source_analyses.v1";

export type AnalyzerResult<T> = { kind: "NOT_APPLICABLE" } | { kind: "RAN"; value: T; sha256: string } | { kind: "ERROR"; error: string };

export interface ReviewSourceAnalyses {
  schema: typeof REVIEW_SOURCES_SCHEMA;
  binding: SourceBinding;
  /** Every in-scope file the inventory classified (language null: no recognized source language). */
  files: ClassifiedFile[];
  /** The inventory's own coverage ledger (C# endpoints/values/interop, metadata, ...). */
  inventory_analyses: Inventory["analyses"];
  /** C# helper facts (rules, parse state); null when no C# ran. */
  csharp: Inventory["csharp"];
  inventory_sha256: string;
  dataflow: AnalyzerResult<Dataflow>;
  python: AnalyzerResult<PythonAnalysis>;
  cpp: AnalyzerResult<CppAnalysis>;
}

export interface ReviewSourceOptions extends RunInventoryOptions {
  /** Test seams: supply (or, with null, disable) a parser instead of loading the hash-locked one. */
  pythonParser?: PythonParser | null;
  cppParser?: CppParser | null;
}

const isNode = (f: ClassifiedFile): boolean => f.language === "javascript" || f.language === "typescript";
const isPython = (f: ClassifiedFile): boolean => f.language === "python";
const isCpp = (f: ClassifiedFile): boolean => f.language === "cpp" || f.language === "c-or-cpp-header";

async function attempt<T>(applies: boolean, f: () => T | Promise<T>): Promise<AnalyzerResult<T>> {
  if (!applies) return { kind: "NOT_APPLICABLE" };
  try {
    const value = await f();
    return { kind: "RAN", value, sha256: hashJson(value) };
  } catch (e) { logSwallowed("review_sources.attempt_failed", e);
    return { kind: "ERROR", error: e instanceof Error ? `${e.name}: ${e.message}` : String(e) };
  }
}

/** Throws only when the inventory itself fails (the caller reports every source analysis NOT_PERFORMED with that error). */
export async function runReviewSourceAnalyses(root: string, opts: ReviewSourceOptions = {}): Promise<ReviewSourceAnalyses> {
  let cap: InventoryCapture | null = null;
  const { inventory, binding } = runInventory(root, opts, (c) => { cap = c; });
  if (cap === null) throw new Error("inventory did not produce intermediate results");
  const c: InventoryCapture = cap;
  return {
    schema: REVIEW_SOURCES_SCHEMA,
    binding,
    files: c.files,
    inventory_analyses: inventory.analyses,
    csharp: inventory.csharp,
    inventory_sha256: hashJson(inventory),
    dataflow: await attempt(c.files.some(isNode), () => dataflowFromInventory(inventory, binding, c)),
    python: await attempt(c.files.some(isPython), () => pythonAnalysisFromInventory(binding, c, opts.pythonParser !== undefined ? { parser: opts.pythonParser } : {})),
    cpp: await attempt(c.files.some(isCpp), () => cppAnalysisFromInventory(inventory, binding, c, opts.cppParser !== undefined ? { parser: opts.cppParser } : {})),
  };
}
