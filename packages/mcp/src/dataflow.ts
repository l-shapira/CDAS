import { existsSync } from "node:fs";
import { isAbsolute } from "node:path";
import { canonicalJson, LimitExceededError } from "@cdas/core";
import { buildAttackGraph, InventoryError, PolicyError, runDataflow, summarizeDataflow, type Dataflow } from "@cdas/repo-intel";
import { GitSafetyError } from "@cdas/store";
import { currentDedeReview, contextFor, documentFor } from "./dede.js";
import { loadRunManifest, type RunManifestReference } from "./dede-run-manifest.js";
import { resolveCacheRoot } from "./cache-root.js";
import { cdasPolicy } from "./inventory.js";
import { runLogLogger } from "./run-log.js";
import { findingsScope, isFindingsPath, logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary, matchesFindingsBinding } from "./stage0.js";

/**
 * `cdas_trace_dataflow` and `cdas_get_attack_graph` (Stage 6). Read-only and syntax-only: the repository is read through
 * the binding-verified reader; nothing is built, installed or executed. Results are filtered views of one
 * deterministic `cdas.dataflow.v1`; the filter never changes a verdict and its echo is part of the result. A filtered
 * view's summary and gate are recomputed from the flows and rules it contains; the repository-wide assessment is
 * returned separately and labelled, so a view can never be read as describing the whole repository.
 */

export const TRACE_RESULT_SCHEMA = "cdas.trace_dataflow_result.v1";

export interface DataflowArgs {
  root: string;
  deny?: string[] | undefined;
  endpoint_id?: string | undefined;
  path_prefix?: string | undefined;
  verdict?: string | undefined;
}

type Out = { ok: true; text: string } | { ok: false; text: string };

function compute(args: DataflowArgs): { df: Dataflow; endpoints: Parameters<typeof buildAttackGraph>[1]; consumers: Parameters<typeof buildAttackGraph>[2]; stage0: ReturnType<typeof requireStage0Dede> } | { error: string } {
  if (!isAbsolute(args.root)) return { error: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { error: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  let stage0;
  try { stage0 = requireStage0Dede(args.root); } catch (e) { return { error: `STAGE0_DEDE_EXPORT_UNAVAILABLE: ${e instanceof Error ? e.message : String(e)}` }; }
  logStage0DedeConsumption(stage0, "source-dataflow", "project and file ownership associations");
  const scope = findingsScope(stage0, args.deny);
  const r = runDataflow(args.root, { scope, policy: cdasPolicy() });
  if (!matchesFindingsBinding(stage0, r.binding)) return { error: "STALE_STAGE0_EXPORT: dataflow source binding differs from the Stage 0 DEDE export" };
  return {
    df: r.dataflow,
    endpoints: r.capture.node.endpoints.map((e) => ({ endpoint_id: e.endpoint_id, kind: e.kind, method: e.method, path: e.path, origin: e.origin })),
    consumers: r.capture.node.consumers.map((c) => ({ consumer_id: c.consumer_id, framework: c.framework, source: c.source, registration: c.registration, origin: c.origin })),
    stage0,
  };
}

function associationForPath(profile: NonNullable<ReturnType<typeof requireStage0Dede>["dede"]>, path: string) {
  const matches = (profile.discovery?.associations ?? []).flatMap(a => a.files.filter(f => f.path === path).map(f => ({ project: a.project, status: f.status, basis: f.basis })));
  return matches.length ? { status: matches.length > 1 ? "SHARED" : matches[0]!.status.toUpperCase(), projects: matches.map(m => m.project).sort(), evidence: matches } : { status: "UNASSOCIATED", projects: [], evidence: [] };
}

const guarded = (f: () => Out): Out => {
  try { return f(); } catch (e) {
    if (e instanceof GitSafetyError || e instanceof InventoryError || e instanceof LimitExceededError || e instanceof PolicyError) {
      runLogLogger.event("mcp.dataflow.refused", { error: e.message }, "WARN");
      return { ok: false, text: e.message };
    }
    throw e;
  }
};

const filterActive = (a: DataflowArgs): boolean => a.endpoint_id !== undefined || a.path_prefix !== undefined || a.verdict !== undefined;

function filtered(df: Dataflow, a: DataflowArgs): Dataflow {
  const keep = (id: string[]): boolean => a.endpoint_id === undefined || id.includes(a.endpoint_id);
  const flows = df.flows
    .filter((f) => a.path_prefix === undefined || f.location.path.startsWith(a.path_prefix))
    .map((f) => ({ ...f, origins: f.origins.filter((o) => keep(o.endpoint_ids) && (a.verdict === undefined || o.guard?.verdict === a.verdict)) }))
    .filter((f) => f.origins.length > 0 || (a.endpoint_id === undefined && a.verdict === undefined));
  const originIds = new Set(flows.flatMap((f) => f.origins.map((o) => o.origin_id)));
  const rules = df.rules.filter((r) => originIds.has(r.origin_id));
  return { ...df, flows, rules, ...summarizeDataflow(flows, rules, df.analyses) };
}

async function configureCoverage(doc: ReturnType<typeof requireStage0Dede>, explicit: RunManifestReference | undefined) {
  const review = currentDedeReview();
  const reference = explicit ?? review?.runManifest;
  if (!review || !reference) return { status: "UNAVAILABLE", reason: "No compatible DEDE execution manifest was supplied" };
  try {
    const manifest = await loadRunManifest(reference, { reviewId: review.reviewId, storage: review.storage ?? resolveCacheRoot() }, contextFor(documentFor(review.profile)));
    const evidence = manifest.configureEvidence.map(({ configuration, ...entry }) => ({
      ...entry, status: configuration.status, compile_context_status: configuration.compilation?.status ?? "UNAVAILABLE",
      compilation_digest: configuration.compilation?.digest ?? null,
      translation_units_checked: (configuration.compilation?.semantic?.processed ?? []).filter(path => isFindingsPath(doc, path)),
    }));
    return { status: evidence.length ? "AVAILABLE" : "UNAVAILABLE", manifest_digest: reference.digest, evidence };
  } catch {
    return { status: "INVALID_EXECUTION_EVIDENCE", manifest_digest: reference.digest, reason: "Execution manifest failed DEDE binding or digest validation" };
  }
}

export async function traceDataflowTool(args: DataflowArgs & { run_manifest?: RunManifestReference | undefined }): Promise<Out> {
  const source = guarded(() => {
    const c = compute(args);
    if ("error" in c) return { ok: false, text: c.error };
    const view = filtered(c.df, args);
    return {
      ok: true,
      text: canonicalJson({
        schema: TRACE_RESULT_SCHEMA,
        filter: { endpoint_id: args.endpoint_id ?? null, path_prefix: args.path_prefix ?? null, verdict: args.verdict ?? null },
        shown: { flows: view.flows.length, of: c.df.flows.length },
        scope: filterActive(args) ? "FILTERED_VIEW" : c.stage0.findings_path ? "SELECTED_DIRECTORY" : "WHOLE_REPOSITORY",
        repository_wide: { summary: c.df.summary, gate: c.df.gate },
        dataflow: view,
        project_applicability: view.flows.map(flow => ({ path: flow.location.path, association: associationForPath(c.stage0.dede!, flow.location.path) })),
        discovery_evidence: stage0DiscoverySummary(c.stage0),
        uncovered_source_limitations: c.df.analyses.filter(a => /uncovered|not covered/i.test(a.reason)).map(a => ({ analysis_id: a.analysis_id, status: a.status, reason: a.reason, units: a.units })),
      }),
    };
  });
  if (!source.ok) return source;
  const configuration_evidence = await configureCoverage(requireStage0Dede(args.root), args.run_manifest);
  return { ok: true, text: canonicalJson({ ...JSON.parse(source.text), configuration_evidence }) };
}

export function attackGraphTool(args: DataflowArgs): Out {
  return guarded(() => {
    const c = compute(args);
    if ("error" in c) return { ok: false, text: c.error };
    const graph = buildAttackGraph(filtered(c.df, args), c.endpoints, c.consumers);
    return { ok: true, text: canonicalJson({ ...graph, discovery_evidence: stage0DiscoverySummary(c.stage0), project_associations: (c.stage0.dede!.discovery?.associations ?? []).map(a => ({ ...a, files: a.files.filter(f => isFindingsPath(c.stage0, f.path)) })), endpoint_scope_basis: "DEDE project associations are included for source correlation; endpoint discovery remains CDAS source analysis" }) };
  });
}
