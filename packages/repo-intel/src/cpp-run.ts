import { bindingHash, type SourceBinding } from "@cdas/store";
import { analyzeCppSources, type CppSourceFile } from "./cpp-analysis.js";
import { loadCppParser, type CppParser } from "./cpp-parser.js";
import type { CppAnalysis } from "./cpp-schema.js";
import { runInventory, type InventoryCapture, type RunInventoryOptions } from "./inventory.js";
import type { Inventory } from "./schemas.js";

/**
 * Stage 5B entry point: `cdas.cpp_analysis.v1` for a repository. Reuses the Stage 4a inventory run (same binding,
 * scope and policy rules, read-only) for file classification, source reads and build metadata, then parses C++ with the
 * hash-locked tree-sitter-cpp grammar. Nothing is built, preprocessed or executed.
 */

export const CPP_TOOL_ID = "cdas.repo-intel.cpp@stage-5b";
const CPP_EXT = /\.(cpp|cc|cxx|c\+\+|cp|ixx|cppm|hpp|hh|hxx|h\+\+|ipp|tpp|inl)$/i;
const MAX_CPP_FILE_BYTES = 2 * 1024 * 1024;

export interface RunCppOptions extends RunInventoryOptions {
  /** Test seam: supply a parser instead of loading the locked one. */
  parser?: CppParser | null;
}

export async function runCppAnalysis(root: string, opts: RunCppOptions = {}): Promise<{ analysis: CppAnalysis; binding: SourceBinding; capture: InventoryCapture }> {
  let cap: InventoryCapture | null = null;
  const { inventory, binding } = runInventory(root, opts, (c) => { cap = c; });
  if (cap === null) throw new Error("inventory did not produce intermediate results");
  return { analysis: await cppAnalysisFromInventory(inventory, binding, cap, opts), binding, capture: cap };
}

/** The Stage 5B C++ analysis of one inventory run (runCppAnalysis, and Stage 11 on its shared binding). */
export async function cppAnalysisFromInventory(inventory: Inventory, binding: SourceBinding, c: InventoryCapture, opts: { parser?: CppParser | null } = {}): Promise<CppAnalysis> {
  const load = opts.parser !== undefined ? (opts.parser === null ? { ok: false as const, reason: "parser disabled by caller" } : { ok: true as const, parser: opts.parser }) : await loadCppParser();
  const cppFiles = c.files.filter((f) => CPP_EXT.test(f.path) || f.language === "c-or-cpp-header").sort((a, b) => (a.path < b.path ? -1 : 1));
  const sources: CppSourceFile[] = [];
  const unreadable: string[] = [];
  for (const f of cppFiles) {
    const text = c.read(f.path);
    if (text === null) { unreadable.push(f.path); continue; }
    sources.push({
      path: f.path, text, origin_class: f.test_evidence !== null ? "test" : "production",
      language_basis: f.language === "c-or-cpp-header" ? "ambiguous-header-parsed-as-cpp" : "cpp-extension",
    });
  }
  const buildPaths = new Set(inventory.inventory.cpp.build_metadata.map((b) => b.path));
  const analysis = analyzeCppSources({
    files: sources,
    parser: load.ok ? load.parser : null,
    parser_unavailable_reason: load.ok ? null : load.reason,
    metadata: {
      frameworks: inventory.inventory.cpp.network_frameworks,
      flags: inventory.inventory.cpp.flags_of_interest.filter((f) => buildPaths.has(f.path)),
      inherited: inventory.analyses.filter((a) => ["cpp.compile-metadata", "cpp.include-resolution", "cpp.header-language"].includes(a.analysis_id)),
      unparsed_native_units: [...c.files.filter((f) => f.language === "c").map((f) => f.path), ...unreadable],
    },
    binding: { subject_hash: binding.subject_hash, binding_hash: bindingHash(binding) },
    tool: CPP_TOOL_ID,
    max_file_bytes: MAX_CPP_FILE_BYTES,
  });
  return analysis;
}
