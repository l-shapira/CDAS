import { z } from "zod";
import { canonicalJson, sha256Hex } from "@cdas/core";
import { normalizeGraph, GraphError, type Finding } from "@cdas/findings";
import { PocSourceBindingSchema, ScopeSchema } from "./poc.js";

/**
 * Controlled Finding Chaining Engine (Stage 12, §7.4, §9, §26).
 * Schema: cdas.finding_chain_result.v1
 * Represents prerequisite exploit relationships via `enables` edges.
 */

export const FINDING_CHAIN_RESULT_SCHEMA = "cdas.finding_chain_result.v1";

export const ChainEdgeStatusSchema = z.enum(["PROPOSED", "VALIDATED", "REJECTED", "INCONCLUSIVE"]);
export type ChainEdgeStatus = z.infer<typeof ChainEdgeStatusSchema>;

export const ChainEdgeSchema = z.strictObject({
  from: z.string().min(1),
  to: z.string().min(1),
  status: ChainEdgeStatusSchema,
  prerequisiteReason: z.string().min(1),
  evidenceId: z.string().nullable().optional(),
  reasons: z.array(z.string()).optional(),
});
export type ChainEdge = z.infer<typeof ChainEdgeSchema>;

export const FindingChainRequestSchema = z.strictObject({
  chainId: z.string().min(1).max(200),
  sourceBinding: PocSourceBindingSchema,
  scope: ScopeSchema,
  findingIds: z.array(z.string().min(1)).min(1).max(25),
  proposedEdges: z.array(z.strictObject({
    from: z.string().min(1),
    to: z.string().min(1),
    prerequisiteReason: z.string().min(1),
  })),
});
export type FindingChainRequest = z.infer<typeof FindingChainRequestSchema>;

export const FindingChainResultSchema = z.strictObject({
  schemaVersion: z.literal(FINDING_CHAIN_RESULT_SCHEMA),
  chainId: z.string(),
  sourceBinding: PocSourceBindingSchema,
  scope: ScopeSchema,
  findingIds: z.array(z.string()),
  edges: z.array(ChainEdgeSchema),
  maxDepthEnforced: z.number().int(),
  maxFindingsEnforced: z.number().int(),
  graphDigest: z.string().regex(/^[0-9a-f]{64}$/),
  status: z.enum(["PASS", "PARTIAL", "REJECTED", "CYCLE_DETECTED", "SCOPE_VIOLATION", "LIMIT_EXCEEDED"]),
  reasons: z.array(z.string()),
  limitations: z.array(z.string()),
});
export type FindingChainResult = z.infer<typeof FindingChainResultSchema>;

export const MAX_CHAIN_DEPTH = 5;
export const MAX_CHAIN_FINDINGS = 25;

export interface ChainEvaluationContext {
  findingsMap: Map<string, Finding>;
  currentSourceDigest: string;
}

/**
 * Calculates longest path in a directed acyclic graph.
 */
function computeLongestChainDepth(nodes: readonly string[], edges: readonly { from: string; to: string }[]): number {
  const adj = new Map<string, string[]>();
  const inDegree = new Map<string, number>();
  for (const n of nodes) {
    adj.set(n, []);
    inDegree.set(n, 0);
  }
  for (const e of edges) {
    adj.get(e.from)?.push(e.to);
    inDegree.set(e.to, (inDegree.get(e.to) ?? 0) + 1);
  }

  const dist = new Map<string, number>();
  for (const n of nodes) dist.set(n, 0);

  // Topological traversal
  const queue: string[] = nodes.filter((n) => (inDegree.get(n) ?? 0) === 0);
  while (queue.length > 0) {
    const u = queue.shift()!;
    const uDist = dist.get(u) ?? 0;
    for (const v of adj.get(u) ?? []) {
      if (uDist + 1 > (dist.get(v) ?? 0)) {
        dist.set(v, uDist + 1);
      }
      inDegree.set(v, (inDegree.get(v) ?? 0) - 1);
      if (inDegree.get(v) === 0) queue.push(v);
    }
  }

  let maxD = 0;
  for (const d of dist.values()) {
    if (d > maxD) maxD = d;
  }
  return maxD;
}

export function canonicalizeTarget(target: string): string {
  return target
    .replace(/\\/g, "/")
    .split("/")
    .filter((seg) => seg.length > 0 && seg !== ".")
    .reduce<string[]>((acc, seg) => {
      if (seg === "..") {
        acc.pop();
      } else {
        acc.push(seg);
      }
      return acc;
    }, [])
    .join("/");
}

export function isTargetAuthorized(target: string, authorizedTargets: Set<string>): boolean {
  const canonTarget = canonicalizeTarget(target);
  if (authorizedTargets.has("*") || authorizedTargets.has(canonTarget)) return true;
  for (const rawAuth of authorizedTargets) {
    if (rawAuth === "*") return true;
    const canonAuth = canonicalizeTarget(rawAuth);
    if (canonTarget === canonAuth) return true;
    const prefix = canonAuth.endsWith("/") ? canonAuth : `${canonAuth}/`;
    if (canonTarget.startsWith(prefix)) return true;
  }
  return false;
}

/**
 * Evaluates and validates finding chaining request within authorized scope.
 */
export function evaluateFindingChain(input: unknown, ctx: ChainEvaluationContext): FindingChainResult {
  const req = FindingChainRequestSchema.parse(input);
  const reasons: string[] = [];
  const limitations: string[] = [];

  // 1. Source binding match check
  if (req.sourceBinding.sourceDigest !== ctx.currentSourceDigest) {
    return {
      schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
      chainId: req.chainId,
      sourceBinding: req.sourceBinding,
      scope: req.scope,
      findingIds: req.findingIds,
      edges: [],
      maxDepthEnforced: MAX_CHAIN_DEPTH,
      maxFindingsEnforced: MAX_CHAIN_FINDINGS,
      graphDigest: sha256Hex(canonicalJson([])),
      status: "REJECTED",
      reasons: [`SOURCE_DIGEST_MISMATCH: chain sourceBinding '${req.sourceBinding.sourceDigest}' != '${ctx.currentSourceDigest}'`],
      limitations: ["Source mutated or stale evidence"],
    };
  }

  // 2. Reject duplicate finding IDs
  if (new Set(req.findingIds).size !== req.findingIds.length) {
    return {
      schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
      chainId: req.chainId,
      sourceBinding: req.sourceBinding,
      scope: req.scope,
      findingIds: req.findingIds,
      edges: [],
      maxDepthEnforced: MAX_CHAIN_DEPTH,
      maxFindingsEnforced: MAX_CHAIN_FINDINGS,
      graphDigest: sha256Hex(canonicalJson([])),
      status: "REJECTED",
      reasons: ["DUPLICATE_FINDING_ID: Duplicate finding IDs detected in findingIds"],
      limitations: ["Malformed finding chain request"],
    };
  }

  // 3. Finding count limit (<= 25)
  if (req.findingIds.length > MAX_CHAIN_FINDINGS) {
    return {
      schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
      chainId: req.chainId,
      sourceBinding: req.sourceBinding,
      scope: req.scope,
      findingIds: req.findingIds,
      edges: [],
      maxDepthEnforced: MAX_CHAIN_DEPTH,
      maxFindingsEnforced: MAX_CHAIN_FINDINGS,
      graphDigest: sha256Hex(canonicalJson([])),
      status: "LIMIT_EXCEEDED",
      reasons: [`LIMIT_EXCEEDED: Chain contains ${req.findingIds.length} findings (max ${MAX_CHAIN_FINDINGS})`],
      limitations: ["Chain size exceeded allowable bounds"],
    };
  }

  // 4. Edge endpoints & self-edge & duplicate edge validation
  const findingIdSet = new Set(req.findingIds);
  const edgeSet = new Set<string>();

  for (const edge of req.proposedEdges) {
    if (edge.from === edge.to) {
      return {
        schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
        chainId: req.chainId,
        sourceBinding: req.sourceBinding,
        scope: req.scope,
        findingIds: req.findingIds,
        edges: [],
        maxDepthEnforced: MAX_CHAIN_DEPTH,
        maxFindingsEnforced: MAX_CHAIN_FINDINGS,
        graphDigest: sha256Hex(canonicalJson([])),
        status: "REJECTED",
        reasons: [`SELF_EDGE_DETECTED: Self-loop edge detected on finding '${edge.from}'`],
        limitations: ["Self-referential chain edges are disallowed"],
      };
    }
    const key = `${edge.from}->${edge.to}`;
    if (edgeSet.has(key)) {
      return {
        schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
        chainId: req.chainId,
        sourceBinding: req.sourceBinding,
        scope: req.scope,
        findingIds: req.findingIds,
        edges: [],
        maxDepthEnforced: MAX_CHAIN_DEPTH,
        maxFindingsEnforced: MAX_CHAIN_FINDINGS,
        graphDigest: sha256Hex(canonicalJson([])),
        status: "REJECTED",
        reasons: [`DUPLICATE_EDGE_DETECTED: Duplicate edge detected from '${edge.from}' to '${edge.to}'`],
        limitations: ["Redundant edges rejected"],
      };
    }
    edgeSet.add(key);

    if (!findingIdSet.has(edge.from) || !findingIdSet.has(edge.to)) {
      return {
        schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
        chainId: req.chainId,
        sourceBinding: req.sourceBinding,
        scope: req.scope,
        findingIds: req.findingIds,
        edges: [],
        maxDepthEnforced: MAX_CHAIN_DEPTH,
        maxFindingsEnforced: MAX_CHAIN_FINDINGS,
        graphDigest: sha256Hex(canonicalJson([])),
        status: "REJECTED",
        reasons: [`UNKNOWN_FINDING: Proposed edge endpoints (${edge.from} -> ${edge.to}) must belong to declared findingIds`],
        limitations: ["Undeclared edge endpoints rejected"],
      };
    }
  }

  // 5. Independent scope authorization check for each finding (no authority inheritance!)
  const authorizedTargets = new Set(req.scope.targetIds);
  for (const fId of req.findingIds) {
    const finding = ctx.findingsMap.get(fId);
    if (!finding) {
      return {
        schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
        chainId: req.chainId,
        sourceBinding: req.sourceBinding,
        scope: req.scope,
        findingIds: req.findingIds,
        edges: [],
        maxDepthEnforced: MAX_CHAIN_DEPTH,
        maxFindingsEnforced: MAX_CHAIN_FINDINGS,
        graphDigest: sha256Hex(canonicalJson([])),
        status: "REJECTED",
        reasons: [`UNKNOWN_FINDING: Finding '${fId}' was not found in registered findings`],
        limitations: ["Unknown findings in chain rejected"],
      };
    }
    // Verify each finding's target is in authorizedTargets using boundary-aware match
    const target = finding.sink?.name ?? finding.locations[0]?.path ?? "unknown";
    if (!isTargetAuthorized(target, authorizedTargets)) {
      return {
        schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
        chainId: req.chainId,
        sourceBinding: req.sourceBinding,
        scope: req.scope,
        findingIds: req.findingIds,
        edges: [],
        maxDepthEnforced: MAX_CHAIN_DEPTH,
        maxFindingsEnforced: MAX_CHAIN_FINDINGS,
        graphDigest: sha256Hex(canonicalJson([])),
        status: "SCOPE_VIOLATION",
        reasons: [`SCOPE_VIOLATION: Target '${target}' for finding '${fId}' is not authorized in scope`],
        limitations: ["Attempted authority inheritance across chain edge is blocked"],
      };
    }
  }

  // 6. Cycle detection using normalizeGraph invariants
  const rawEdges = req.proposedEdges.map((e) => ({ from: e.from, to: e.to, type: "enables" as const }));
  const graphNodes = req.findingIds.map((id) => ({ id, type: "finding" as const }));

  try {
    normalizeGraph({ nodes: graphNodes, edges: rawEdges });
  } catch (err) {
    if (err instanceof GraphError) {
      return {
        schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
        chainId: req.chainId,
        sourceBinding: req.sourceBinding,
        scope: req.scope,
        findingIds: req.findingIds,
        edges: [],
        maxDepthEnforced: MAX_CHAIN_DEPTH,
        maxFindingsEnforced: MAX_CHAIN_FINDINGS,
        graphDigest: sha256Hex(canonicalJson([])),
        status: "CYCLE_DETECTED",
        reasons: [`CYCLE_DETECTED: ${err.message}`],
        limitations: ["Cyclic execution plan rejected"],
      };
    }
    throw err;
  }

  // 5. Chain Depth limit (<= 5 validated edges)
  const depth = computeLongestChainDepth(req.findingIds, req.proposedEdges);
  if (depth > MAX_CHAIN_DEPTH) {
    return {
      schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
      chainId: req.chainId,
      sourceBinding: req.sourceBinding,
      scope: req.scope,
      findingIds: req.findingIds,
      edges: [],
      maxDepthEnforced: MAX_CHAIN_DEPTH,
      maxFindingsEnforced: MAX_CHAIN_FINDINGS,
      graphDigest: sha256Hex(canonicalJson([])),
      status: "LIMIT_EXCEEDED",
      reasons: [`LIMIT_EXCEEDED: Chain depth ${depth} exceeds maximum depth ${MAX_CHAIN_DEPTH}`],
      limitations: ["Chain depth exceeded allowable bounds"],
    };
  }

  // 6. Validate each proposed edge against evidence
  const evaluatedEdges: ChainEdge[] = [];
  let allValidated = true;

  for (const pe of req.proposedEdges) {
    const fromF = ctx.findingsMap.get(pe.from);
    const toF = ctx.findingsMap.get(pe.to);

    if (!fromF || !toF) {
      evaluatedEdges.push({
        from: pe.from,
        to: pe.to,
        status: "INCONCLUSIVE",
        prerequisiteReason: pe.prerequisiteReason,
        reasons: ["Missing source or target finding record"],
      });
      allValidated = false;
      continue;
    }

    // An enables edge is VALIDATED only if 'from' has evidence showing exploitable/validated state
    const fromHasProof = fromF.state === "exploitable" || fromF.state === "validated" || fromF.evidence_level === "E4" || fromF.evidence_level === "E5";
    if (fromHasProof) {
      evaluatedEdges.push({
        from: pe.from,
        to: pe.to,
        status: "VALIDATED",
        prerequisiteReason: pe.prerequisiteReason,
        evidenceId: fromF.evidence[0]?.evidence_id ?? null,
      });
    } else {
      evaluatedEdges.push({
        from: pe.from,
        to: pe.to,
        status: "REJECTED",
        prerequisiteReason: pe.prerequisiteReason,
        reasons: [`Prerequisite finding '${pe.from}' has insufficient evidence (state: ${fromF.state}, level: ${fromF.evidence_level})`],
      });
      allValidated = false;
    }
  }

  const graphDigest = sha256Hex(canonicalJson(evaluatedEdges));
  const status = evaluatedEdges.length === 0 ? "PASS" : allValidated ? "PASS" : evaluatedEdges.some((e) => e.status === "VALIDATED") ? "PARTIAL" : "REJECTED";

  return {
    schemaVersion: FINDING_CHAIN_RESULT_SCHEMA,
    chainId: req.chainId,
    sourceBinding: req.sourceBinding,
    scope: req.scope,
    findingIds: req.findingIds,
    edges: evaluatedEdges,
    maxDepthEnforced: MAX_CHAIN_DEPTH,
    maxFindingsEnforced: MAX_CHAIN_FINDINGS,
    graphDigest,
    status,
    reasons,
    limitations,
  };
}
