import { existsSync } from "node:fs";
import { basename, extname, isAbsolute } from "node:path";
import { canonicalJson, LimitExceededError } from "@cdas/core";
import { InventoryError, PolicyError, analyzePythonSemantics, runPythonAnalysis } from "@cdas/repo-intel";
import { GitSafetyError } from "@cdas/store";
import { cdasPolicy } from "./inventory.js";
import { runLogLogger } from "./run-log.js";
import { findingsScope, isFindingsPath, logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary, matchesFindingsBinding } from "./stage0.js";

export interface PythonAnalysisArgs { root: string; deny?: string[] | undefined }

/** Read-only Stage 5 Python syntax/structure analysis. Candidate calls are observations, never confirmed findings. */
export async function pythonAnalysisTool(args: PythonAnalysisArgs): Promise<{ ok: true; text: string } | { ok: false; text: string }> {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  let stage0;
  try { stage0 = requireStage0Dede(args.root); }
  catch (e) { return { ok: false, text: `STAGE0_DEDE_EXPORT_UNAVAILABLE: ${e instanceof Error ? e.message : String(e)}` }; }
  logStage0DedeConsumption(stage0, "python-analysis", "Python project applicability and source ownership");
  try {
    const scope = findingsScope(stage0, args.deny);
    const selected = stage0.dede!.inventory.entries.filter(entry => isFindingsPath(stage0, entry.path));
    const hasEvidenceGap = stage0.capture_errors.length > 0 || selected.some(entry => entry.status !== "available");
    const unavailable = () => ({ ok: true as const, text: canonicalJson({
      schema: "cdas.python_applicability.v1", status: "NOT_APPLICABLE",
      reason: "No Python source was identified in the findings selection", discovery_evidence: stage0DiscoverySummary(stage0),
    }) });
    // Extensionless files can carry a Python shebang. Let the bound source analyzer classify them.
    if (!hasEvidenceGap && !selected.some(entry => /\.pyi?$/i.test(entry.path) || !extname(basename(entry.path)))) return unavailable();
    const { analysis, capture, binding } = await runPythonAnalysis(args.root, { scope, policy: cdasPolicy() });
    if (!matchesFindingsBinding(stage0, binding)) return { ok: false, text: "STALE_STAGE0_EXPORT: Python source binding differs from the Stage 0 DEDE export" };
    if (!hasEvidenceGap && !analysis.files.length) return unavailable();
    const profile = stage0.dede!;
    const pythonProjects = profile.projects.filter(p => p.details?.ecosystem === "python");
    const owners = new Map<string, string[]>();
    for (const association of profile.discovery?.associations ?? []) for (const file of association.files) {
      if (file.status !== "associated") continue;
      owners.set(file.path, [...(owners.get(file.path) ?? []), association.project]);
    }
    const projectFiles = new Map(pythonProjects.map(p => [p.id, new Set([...(p.details?.files ?? []).map(f => f.path), ...(profile.discovery?.associations?.find(a => a.project === p.id)?.files.map(f => f.path) ?? [])])]));
    const files = analysis.files.map(file => {
      const associations = owners.get(file.path) ?? [];
      const pythonOwners = [...new Set(associations.filter(id => pythonProjects.some(p => p.id === id)))].sort();
      const declaredOwners = [...projectFiles].filter(([, paths]) => paths.has(file.path)).map(([id]) => id);
      const ctestOwners = profile.projects.filter(project => project.details?.components?.some(component =>
        component.id.startsWith(`${project.id}:ctest:`) && component.sources.some(source => source.path === file.path && source.status === "available"),
      )).map(project => project.id);
      const projectIds = [...new Set([...(pythonOwners.length ? pythonOwners : declaredOwners), ...ctestOwners])].sort();
      return { ...file, project_applicability: projectIds.length ? { status: "ASSOCIATED", projects: projectIds } : { status: "UNASSOCIATED", projects: [], reason: "No bound Python project or supported test registration identifies the runtime and command for this file. Syntax coverage is retained." } };
    });
    const semantic = await analyzePythonSemantics(files.map(file => {
      const project = file.project_applicability.projects.length === 1
        ? pythonProjects.find(item => item.id === file.project_applicability.projects[0]) : undefined;
      return { path: file.path, project: project?.id ?? null, root: project?.root ?? null, text: file.status === "PARSED" ? capture.read(file.path) : null };
    }));
    const coverage = [
      { type: "syntax", analyzer: analysis.parser, eligible_units: files.length, processed_units: files.filter(file => file.status !== "NOT_PARSED").length,
        uncovered: files.filter(file => file.status !== "PARSED").map(file => ({ path: file.path, reason: file.reason ?? "Syntax analysis was incomplete" })) },
      { type: "semantic-imports", analyzer: semantic.analyzer, eligible_units: semantic.eligible_units,
        processed_units: semantic.processed_units, uncovered: semantic.uncovered },
      { type: "cross-function-or-file-dataflow", analyzer: semantic.analyzer, eligible_units: semantic.eligible_units,
        processed_units: new Set(semantic.forwarding.map(observation => observation.function.path)).size,
        uncovered: [...semantic.uncovered, ...semantic.unresolved.map(gap => ({ path: gap.function.path, reason: `${gap.function.symbol}: ${gap.reason}` }))] },
    ];
    return { ok: true, text: canonicalJson({ ...analysis, files, coverage, semantic_observations: semantic, discovery_evidence: stage0DiscoverySummary(stage0), python_projects: pythonProjects.map(p => ({ project_id: p.id, manifest: p.manifest.path, runtime: p.runtime, dependencies: p.dependencies.filter(d => d.relationship !== "transitive"), lock: p.lock, package_manager: p.details?.packageManager })), unassociated_python_files: files.filter(f => f.project_applicability.status === "UNASSOCIATED").map(f => f.path) }) };
  } catch (e) {
    if (e instanceof GitSafetyError || e instanceof InventoryError || e instanceof LimitExceededError || e instanceof PolicyError) {
      runLogLogger.event("mcp.python_analysis.refused", { error: e.message }, "WARN");
      return { ok: false, text: e.message };
    }
    throw e;
  }
}
