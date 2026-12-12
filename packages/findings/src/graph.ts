import { EvidenceGraphSchema, type EvidenceGraph, type Finding } from "./schemas.js";

/**
 * Evidence graph (doc §0A.9, §36): nodes are findings/evidence/paths/actions/spec requests,
 * edges are typed relations. Dedupe links duplicates to a canonical finding; nothing is deleted.
 */

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export class GraphError extends Error {
  constructor(message: string) {
    super(`GRAPH_INVALID: ${message}`);
    this.name = "GraphError";
  }
}

/** Canonical form: nodes and edges sorted, duplicates rejected, references checked, ordering edges acyclic. */
export function normalizeGraph(g: EvidenceGraph): EvidenceGraph {
  const parsed = EvidenceGraphSchema.parse(g);
  const ids = new Set<string>();
  for (const n of parsed.nodes) {
    if (ids.has(n.id)) throw new GraphError(`duplicate node ${n.id}`);
    ids.add(n.id);
  }
  const seen = new Set<string>();
  for (const e of parsed.edges) {
    if (!ids.has(e.from) || !ids.has(e.to)) throw new GraphError(`edge ${e.from}→${e.to} references a missing node`);
    if (e.from === e.to) throw new GraphError(`self-loop on ${e.from}`);
    const k = `${e.type}|${e.from}|${e.to}`;
    if (seen.has(k)) throw new GraphError(`duplicate edge ${k}`);
    seen.add(k);
  }
  for (const t of ["dedupes", "supersedes", "enables"] as const) assertAcyclic(parsed.edges.filter((e) => e.type === t), t);
  return {
    nodes: [...parsed.nodes].sort((a, b) => cmp(a.id, b.id)),
    edges: [...parsed.edges].sort((a, b) => cmp(a.type, b.type) || cmp(a.from, b.from) || cmp(a.to, b.to)),
  };
}

function assertAcyclic(edges: readonly { from: string; to: string }[], type: string): void {
  const adj = new Map<string, string[]>();
  for (const e of edges) adj.set(e.from, [...(adj.get(e.from) ?? []), e.to]);
  const state = new Map<string, 1 | 2>();
  const visit = (n: string, trail: string[]): void => {
    if (state.get(n) === 2) return;
    if (state.get(n) === 1) throw new GraphError(`cycle in ${type} edges: ${[...trail, n].join(" → ")}`);
    state.set(n, 1);
    for (const m of (adj.get(n) ?? []).sort()) visit(m, [...trail, n]);
    state.set(n, 2);
  };
  for (const n of [...adj.keys()].sort()) visit(n, []);
}

export interface DedupeResult {
  /** root_cause_key → canonical finding id (lowest id in the group). */
  canonical: Record<string, string>;
  /** duplicate → canonical `dedupes` edges. */
  edges: { from: string; to: string; type: "dedupes" }[];
}

/** Group by root cause. Duplicates stay in the record set and are linked; the canonical id is deterministic. */
export function dedupe(findings: readonly Finding[]): DedupeResult {
  const groups = new Map<string, string[]>();
  for (const f of findings) groups.set(f.root_cause_key, [...(groups.get(f.root_cause_key) ?? []), f.finding_id]);
  const canonical: Record<string, string> = {};
  const edges: DedupeResult["edges"] = [];
  for (const key of [...groups.keys()].sort()) {
    const ids = groups.get(key)!.sort(cmp);
    canonical[key] = ids[0]!;
    for (const d of ids.slice(1)) edges.push({ from: d, to: ids[0]!, type: "dedupes" });
  }
  return { canonical, edges };
}

/** Graph for a finding set: findings, their evidence and paths, spec requests they await, and dedupe edges. */
export function buildGraph(findings: readonly Finding[], extra: EvidenceGraph = { nodes: [], edges: [] }): EvidenceGraph {
  const nodes = new Map<string, EvidenceGraph["nodes"][number]>();
  const edges: EvidenceGraph["edges"] = [...extra.edges];
  const add = (id: string, type: EvidenceGraph["nodes"][number]["type"]) => {
    const prior = nodes.get(id);
    if (prior && prior.type !== type) throw new GraphError(`node ${id} used as ${prior.type} and ${type}`);
    nodes.set(id, { id, type });
  };
  for (const n of extra.nodes) add(n.id, n.type);
  for (const f of findings) {
    add(f.finding_id, "finding");
    for (const e of f.evidence) {
      add(e.evidence_id, "evidence");
      edges.push({ from: e.evidence_id, to: f.finding_id, type: e.polarity === "supports" ? "supports" : "refutes" });
    }
    if (f.path) {
      add(f.path.path_id, "path");
      edges.push({ from: f.path.path_id, to: f.finding_id, type: "supports" });
    }
    if (f.spec_request_id) {
      add(f.spec_request_id, "spec_request");
      edges.push({ from: f.finding_id, to: f.spec_request_id, type: "awaits" });
    }
  }
  edges.push(...dedupe(findings).edges);
  // The same evidence/path may support several findings; collapse exact duplicate edges only.
  const uniq = new Map(edges.map((e) => [`${e.type}|${e.from}|${e.to}`, e]));
  return normalizeGraph({ nodes: [...nodes.values()], edges: [...uniq.values()] });
}
