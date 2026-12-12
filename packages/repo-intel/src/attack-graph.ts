import ts from "typescript";
import { hashJson } from "@cdas/core";
import { type Location } from "@cdas/findings";
import { analyzeDataflow } from "./dataflow.js";
import {
  ATTACK_GRAPH_SCHEMA, AttackGraphSchema, DATAFLOW_SCHEMA, DataflowSchema,
  type AttackGraph, type Dataflow, type PathCodeFlow, type SarifThreadFlowLocation,
} from "./flow-schema.js";
import { FLOW_RULES, flowRulesHash } from "./flow-vocab.js";
import { bindingHash, type SourceBinding } from "@cdas/store";
import { runInventory, type InventoryCapture, type RunInventoryOptions } from "./inventory.js";
import type { Inventory } from "./schemas.js";
import { byCodeUnit } from "./source.js";

/**
 * Stage 6 entry points: `runDataflow` (cdas.dataflow.v1) and `buildAttackGraph` (cdas.attack_graph.v1).
 * Both are read-only: the repository is read through the Stage 4a binding-verified reader; nothing is executed.
 */

export const DATAFLOW_TOOL_ID = "cdas.repo-intel.dataflow@stage-6";

const locKey = (l: Location): string => `${l.path}:${l.line ?? 0}:${l.column ?? 0}`;

/**
 * Summary and gate of a set of flows/rules. Used for the whole report and, by `cdas_trace_dataflow`, for a filtered view,
 * so a view's counts and blockers always describe exactly the flows and rules it contains. The coverage ledger
 * (`analyses`) bounds every view and is therefore always included in the gate.
 */
export function summarizeDataflow(flows: Dataflow["flows"], rules: Dataflow["rules"], analyses: Dataflow["analyses"]): Pick<Dataflow, "summary" | "gate"> {
  const by_kind: Record<string, number> = {};
  const by_verdict: Record<string, number> = {};
  let origins = 0;
  for (const f of flows) for (const o of f.origins) {
    origins++;
    by_kind[o.kind] = (by_kind[o.kind] ?? 0) + 1;
    if (o.guard) by_verdict[o.guard.verdict] = (by_verdict[o.guard.verdict] ?? 0) + 1;
  }
  const prod = rules.filter((r) => r.origin_class === "production");
  const blockers: string[] = [];
  for (const r of prod) blockers.push(`${r.status === "FAIL" ? "RULE_VIOLATION" : r.status === "INCONCLUSIVE" ? "RULE_INCONCLUSIVE" : "RULE_NOT_PERFORMED"}:${r.rule_id} at ${r.location.path}:${r.location.line}: ${r.message}`);
  for (const an of analyses) if (an.status === "NOT_PERFORMED" || an.status === "INCONCLUSIVE") blockers.push(`${an.status}:${an.analysis_id}: ${an.reason}`);
  for (const f of flows) if (f.origin_class === "production" && f.envelope.status !== "COVERED" && f.spec_request_id)
    blockers.push(`SPEC_REQUEST_OPEN:${f.spec_request_id}: ${f.symbol}`);
  return {
    summary: {
      flows: flows.length, origins, by_kind, by_verdict,
      rule_fail: prod.filter((r) => r.status === "FAIL").length,
      rule_not_performed: prod.filter((r) => r.status === "NOT_PERFORMED").length,
      rule_inconclusive: prod.filter((r) => r.status === "INCONCLUSIVE").length,
      test_fail: rules.filter((r) => r.origin_class === "test" && r.status === "FAIL").length,
    },
    gate: { clean: blockers.length === 0, blockers },
  };
}

export function runDataflow(root: string, opts: RunInventoryOptions = {}): { dataflow: Dataflow; binding: SourceBinding; capture: InventoryCapture } {
  let cap: InventoryCapture | null = null;
  const { inventory, binding } = runInventory(root, opts, (c) => { cap = c; });
  if (cap === null) throw new Error("inventory did not produce intermediate results");
  return { dataflow: dataflowFromInventory(inventory, binding, cap), binding, capture: cap };
}

/** The Stage 6 dataflow of one inventory run (runDataflow, and Stage 11, which runs every source analysis on one binding). */
export function dataflowFromInventory(inventory: Inventory, binding: SourceBinding, c: InventoryCapture): Dataflow {
  const nodeEndpoints = inventory.endpoints.filter((e) => e.language === "node");
  const a = analyzeDataflow({
    graph: c.graph, endpoints: nodeEndpoints, consumers: inventory.consumers, scan: c.node.scan, candidates: inventory.values.candidates,
    effective: c.envelopes.effective, spec_requests: inventory.values.spec_requests, lexicon: c.lexicon,
    deferred: {
      csharp: c.files.filter((f) => f.language === "csharp").map((f) => f.path),
      python: c.files.filter((f) => f.language === "python").map((f) => f.path),
      cpp: c.files.filter((f) => /\.(cpp|cc|cxx|c\+\+|cp|ixx|cppm|hpp|hh|hxx|h\+\+|ipp|tpp|inl)$/i.test(f.path) || f.language === "c" || f.language === "c-or-cpp-header").map((f) => f.path),
    },
  });
  const dataflow = DataflowSchema.parse({
    schema: DATAFLOW_SCHEMA,
    cdas: { tool: DATAFLOW_TOOL_ID, stage: "6", parser: { name: "typescript", version: ts.version }, rules_hash: flowRulesHash(), rules_version: FLOW_RULES.version },
    binding: { subject_hash: binding.subject_hash, binding_hash: bindingHash(binding), lexicon_hash: c.lexicon.hash, declaration_set_hash: c.envelopes.declaration_set_hash },
    mode: "SYNTAX_ONLY",
    flows: a.flows, rules: a.rules,
    ...summarizeDataflow(a.flows, a.rules, a.analyses),
    analyses: a.analyses,
  });
  return dataflow;
}

/** Attack graph over a dataflow report (doc §0A.4: source → transform → validation → authorization → sink → side effect). */
export function buildAttackGraph(
  df: Dataflow,
  endpoints: ReadonlyArray<{ endpoint_id: string; kind: string; method: string | null; path: string | null; origin: "production" | "test" }>,
  consumers: ReadonlyArray<{ consumer_id: string; framework: string; source: string | null; registration: Location; origin: "production" | "test" }> = [],
): AttackGraph {
  const nodes = new Map<string, AttackGraph["nodes"][number]>();
  const edges: AttackGraph["edges"] = [];
  const paths: AttackGraph["paths"] = [];
  const addNode = (type: AttackGraph["nodes"][number]["type"], label: string, location: Location | null, evidence: "STATIC_FACT" | "STATIC_INDICATOR"): string => {
    const id = `N-${hashJson({ type, label, loc: location ? locKey(location) : null }).slice(0, 16)}`;
    if (!nodes.has(id)) nodes.set(id, { node_id: id, type, label, location, evidence });
    return id;
  };
  const epById = new Map(endpoints.map((e) => [e.endpoint_id, e]));
  const consById = new Map(consumers.map((c) => [c.consumer_id, c]));
  const perEntry = new Map<string, { flows: Set<string>; unresolved: Set<string> }>();
  const perConsumer = new Map<string, { flows: Set<string>; unresolved: Set<string> }>();
  for (const f of df.flows) for (const o of f.origins) {
    // Endpoint entries first (unchanged), then message-consumer entries; an origin with neither keeps a single entry-less path.
    const ids: Array<{ id: string | null; consumer: boolean }> = [
      ...o.endpoint_ids.map((id) => ({ id, consumer: false })),
      ...o.consumer_ids.map((id) => ({ id, consumer: true })),
    ];
    if (ids.length === 0) ids.push({ id: null, consumer: false });
    for (const { id: entry, consumer } of ids) {
      const path_id = `PATH-${hashJson(consumer ? { o: o.origin_id, c: entry } : { o: o.origin_id, e: entry }).slice(0, 16)}`;
      const nodeIds: string[] = [];
      if (entry !== null) {
        if (consumer) {
          const c = consById.get(entry);
          nodeIds.push(addNode("entry", c ? `MESSAGE CONSUMER ${c.framework} ${c.source ?? "(unresolved source)"}` : `MESSAGE CONSUMER ${entry}`, c?.registration ?? null, "STATIC_FACT"));
        } else {
          const ep = epById.get(entry);
          nodeIds.push(addNode("entry", ep ? `${ep.kind} ${ep.method ?? ""} ${ep.path ?? ""}`.replace(/\s+/g, " ").trim() : entry, null, "STATIC_FACT"));
        }
        const map = consumer ? perConsumer : perEntry;
        const e = map.get(entry) ?? map.set(entry, { flows: new Set(), unresolved: new Set() }).get(entry)!;
        e.flows.add(f.flow_id);
        if (o.reachability === "UNRESOLVED") e.unresolved.add(f.flow_id);
      }
      for (const s of o.steps) {
        const type = s.role === "side-effect" ? "side-effect" : s.role;
        const ind = s.role === "authorization" || s.role === "validation";
        nodeIds.push(addNode(type, s.note, s.location, ind ? "STATIC_INDICATOR" : "STATIC_FACT"));
      }
      nodeIds.forEach((id, i) => { if (i > 0) edges.push({ from: nodeIds[i - 1]!, to: id, order: i, path_id }); });
      paths.push({
        path_id, flow_id: f.flow_id, origin_id: o.origin_id, entry, ...(consumer ? { entry_kind: "CONSUMER" as const } : {}), reachability: o.reachability,
        guard_verdict: o.guard?.verdict ?? null, origin_class: f.origin_class, steps: o.steps, node_ids: nodeIds,
      });
    }
  }
  const limits = df.analyses.filter((a) => a.status !== "PERFORMED").map((a) => `${a.status}:${a.analysis_id}`).sort(byCodeUnit);
  const entries = endpoints.map((e) => {
    const p = perEntry.get(e.endpoint_id);
    return { endpoint_id: e.endpoint_id, kind: e.kind, method: e.method, path: e.path, origin: e.origin, flows: p?.flows.size ?? 0, unresolved_flows: p?.unresolved.size ?? 0 };
  }).sort((a, b) => byCodeUnit(a.endpoint_id, b.endpoint_id));
  const key = (e: AttackGraph["edges"][number]): string => `${e.path_id}|${String(e.order).padStart(6, "0")}`;
  const sortedPaths = paths.sort((a, b) => byCodeUnit(a.path_id, b.path_id));
  const code_flows: PathCodeFlow[] = [];
  for (const p of sortedPaths) {
    const locations: SarifThreadFlowLocation[] = [];
    for (const nid of p.node_ids) {
      const node = nodes.get(nid);
      if (!node || node.location === null) continue;
      const uri = node.location.path.replace(/\\/g, "/").replace(/^\.?\//, "");
      const region = typeof node.location.line === "number" ? { startLine: node.location.line } : undefined;
      locations.push({
        location: {
          physicalLocation: {
            artifactLocation: { uri },
            ...(region ? { region } : {}),
          },
          message: { text: node.label },
        },
        nestingLevel: 0,
      });
    }
    if (locations.length > 0) {
      code_flows.push({
        path_id: p.path_id,
        codeFlows: [{ threadFlows: [{ locations }] }],
      });
    }
  }
  return AttackGraphSchema.parse({
    schema: ATTACK_GRAPH_SCHEMA,
    dataflow_digest: hashJson(df),
    nodes: [...nodes.values()].sort((a, b) => byCodeUnit(a.node_id, b.node_id)),
    edges: edges.sort((a, b) => byCodeUnit(key(a), key(b))),
    paths: sortedPaths,
    entries,
    ...(consumers.length ? {
      consumer_entries: consumers.map((c) => {
        const p = perConsumer.get(c.consumer_id);
        return { consumer_id: c.consumer_id, framework: c.framework, source: c.source, origin: c.origin, flows: p?.flows.size ?? 0, unresolved_flows: p?.unresolved.size ?? 0 };
      }).sort((a, b) => byCodeUnit(a.consumer_id, b.consumer_id)),
    } : {}),
    ...(code_flows.length ? { code_flows } : {}),
    limits,
  });
}
