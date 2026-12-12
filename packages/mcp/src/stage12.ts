import { existsSync } from "node:fs";
import { isAbsolute } from "node:path";
import { z } from "zod";
import { canonicalJson, hashJson, sha256Hex, logSwallowed } from "@cdas/core";
import {
  executePoc,
  PocSchema,
  evaluateFindingChain,
  canonicalizeTarget,
  isTargetAuthorized,
} from "@cdas/adversary";
import { buildSourceManifest, assertGitSafe, isGitWorkTree, runGit } from "@cdas/store";
import { type Finding } from "@cdas/findings";
import { logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";

function nextRequestId(op: string, input: unknown): string {
  return `req-${op}-${hashJson(input).slice(0, 12)}`;
}

/**
 * Stage 12 MCP Operations & Handlers (Stage 12, Â§8, Â§9, Â§10, Â§24).
 * Tools:
 *  - cdas_validate_finding
 *  - cdas_run_poc
 *  - cdas_chain_findings
 * Schema: cdas.operation_result.v1
 */

export const OPERATION_RESULT_SCHEMA = "cdas.operation_result.v1";

export type Reply = { ok: true; text: string } | { ok: false; text: string };

export interface OperationResult {
  schemaVersion: typeof OPERATION_RESULT_SCHEMA;
  requestId: string;
  operation: "cdas_validate_finding" | "cdas_run_poc" | "cdas_chain_findings";
  sourceBinding: {
    mode: "GIT" | "LOCAL_SNAPSHOT";
    sourceDigest: string;
  };
  status: "PASS" | "FAIL" | "INCONCLUSIVE" | "CONTAINMENT_UNAVAILABLE" | "REJECTED" | "LIMIT_EXCEEDED" | "SCOPE_VIOLATION" | "CYCLE_DETECTED" | "STALE";
  reasonCodes: string[];
  findingIds: string[];
  evidenceIds: string[];
  artifactDigests: Record<string, string>;
  freshness: "CURRENT" | "STALE";
  limitations: string[];
  stage0_discovery?: Record<string, unknown>;
  details?: unknown;
}

function operationJson(root: string, result: OperationResult): string {
  const stage0 = requireStage0Dede(root);
  logStage0DedeConsumption(stage0, result.operation, "source-bound discovery context attached to operation result");
  return canonicalJson({ ...result, stage0_discovery: stage0DiscoverySummary(stage0) });
}

function detectSourceModeAndDigest(root: string): { mode: "GIT" | "LOCAL_SNAPSHOT"; sourceDigest: string } {
  const { sourceDigest: manifestDigest } = buildSourceManifest(root);
  let isGit = false;
  try { isGit = isGitWorkTree(root); } catch (e) { logSwallowed("stage12.detect_source_mode_and_digest_failed", e, {}, "INFO"); }
  if (isGit) {
    try {
      assertGitSafe(root);
      const headCommit = runGit(root, ["rev-parse", "HEAD"]).trim();
      const sourceDigest = sha256Hex(`git:${headCommit}:${manifestDigest}`);
      return { mode: "GIT", sourceDigest };
    } catch (e) { logSwallowed("stage12.detect_source_mode_and_digest_failed", e, {}, "INFO");
      // Fallback to local snapshot if git fails safely or is not a git work tree
    }
  }
  return { mode: "LOCAL_SNAPSHOT", sourceDigest: manifestDigest };
}

function rootCheck(root: string): Reply | null {
  if (!isAbsolute(root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${root}'` };
  if (!existsSync(root)) return { ok: false, text: `INVALID_ARGUMENT: root '${root}' does not exist` };
  try { requireStage0Dede(root); }
  catch (error) { return { ok: false, text: `STAGE0_DEDE_EXPORT_UNAVAILABLE: ${error instanceof Error ? error.message : String(error)}` }; }
  return null;
}

// In-memory finding registry for tests and review state
const findingsStore = new Map<string, Finding>();

export function registerFindingForTesting(finding: Finding): void {
  findingsStore.set(finding.finding_id, finding);
}

export function clearFindingsStore(): void {
  findingsStore.clear();
}

export const HypothesisSchema = z.strictObject({
  hypothesisId: z.string().min(1),
  findingId: z.string().min(1),
  targetId: z.string().min(1),
  attackVector: z.enum(["NETWORK", "LOCAL", "INPUT_INJECTION", "FILE_SYSTEM", "STATE_CONFUSION", "AUTHENTICATION_BYPASS"]),
  expectedPrecondition: z.string().min(5),
  expectedImpact: z.enum(["STATE_CORRUPTION", "PRIVILEGE_ESCALATION", "DATA_DISCLOSURE", "DENIAL_OF_SERVICE", "ARBITRARY_EXECUTION"]),
  verifiableConditions: z.array(z.string().min(3)).min(1),
});
export type Hypothesis = z.infer<typeof HypothesisSchema>;

export interface AuthorizationRecord {
  authorizationId: string;
  targetIds: string[];
  permissions: string[];
  valid: boolean;
}

const authorizationStore = new Map<string, AuthorizationRecord>();

export function registerAuthorizationRecord(rec: AuthorizationRecord): void {
  authorizationStore.set(rec.authorizationId, rec);
}

export function clearAuthorizationStore(): void {
  authorizationStore.clear();
}

// -------------------------------------------------------------
// 1. cdas_validate_finding
// -------------------------------------------------------------
export interface ValidateFindingArgs {
  root: string;
  finding_id: string;
  source_digest?: string | undefined;
  authorization_id: string;
  target_id: string;
  hypothesis: unknown;
}

export async function validateFindingTool(args: ValidateFindingArgs): Promise<Reply> {
  const bad = rootCheck(args.root);
  if (bad) return bad;

  const requestId = nextRequestId("val", args);
  const current = detectSourceModeAndDigest(args.root);

  if (args.source_digest && args.source_digest !== current.sourceDigest) {
    const res: OperationResult = {
      schemaVersion: OPERATION_RESULT_SCHEMA,
      requestId,
      operation: "cdas_validate_finding",
      sourceBinding: current,
      status: "STALE",
      reasonCodes: ["SOURCE_DIGEST_MISMATCH"],
      findingIds: [args.finding_id],
      evidenceIds: [],
      artifactDigests: {},
      freshness: "STALE",
      limitations: ["Source mutated or stale evidence"],
    };
    return { ok: false, text: operationJson(args.root, res) };
  }

  const finding = findingsStore.get(args.finding_id);
  const reasonCodes: string[] = [];
  const limitations: string[] = [];

  if (!finding) {
    reasonCodes.push("FINDING_NOT_FOUND");
    limitations.push(`Finding '${args.finding_id}' not found in registry`);
  }

  // Validate Structured Hypothesis Contract
  let parsedHypothesis: Hypothesis | null = null;
  try {
    const rawHyp = typeof args.hypothesis === "string" ? JSON.parse(args.hypothesis) : args.hypothesis;
    parsedHypothesis = HypothesisSchema.parse(rawHyp);
  } catch (e) { logSwallowed("stage12.validate_finding_tool_failed", e, {}, "INFO");
    reasonCodes.push("INVALID_HYPOTHESIS");
    limitations.push(`Hypothesis does not satisfy required contract: ${(e as Error).message}`);
  }

  if (parsedHypothesis) {
    if (parsedHypothesis.findingId !== args.finding_id) {
      reasonCodes.push("HYPOTHESIS_FINDING_MISMATCH");
      limitations.push(`Hypothesis findingId '${parsedHypothesis.findingId}' does not match finding '${args.finding_id}'`);
    }
  }

  // Verify target matching finding's location / sink
  const findingTarget = canonicalizeTarget(finding?.sink?.name ?? finding?.locations[0]?.path ?? "");
  const requestedTarget = canonicalizeTarget(args.target_id);
  if (finding && findingTarget !== requestedTarget && requestedTarget !== "*") {
    reasonCodes.push("TARGET_MISMATCH");
    limitations.push(`Finding target '${findingTarget}' does not match requested target '${requestedTarget}'`);
  }

  // Verify authorization record if present in store
  let scopeAuthorized = true;
  if (authorizationStore.size > 0) {
    const authRec = authorizationStore.get(args.authorization_id);
    if (!authRec || !authRec.valid) {
      reasonCodes.push("INVALID_AUTHORIZATION");
      limitations.push(`Authorization '${args.authorization_id}' is invalid or missing`);
      scopeAuthorized = false;
    } else if (!isTargetAuthorized(requestedTarget, new Set(authRec.targetIds))) {
      reasonCodes.push("UNAUTHORIZED_TARGET");
      limitations.push(`Target '${requestedTarget}' is not authorized under authorization '${args.authorization_id}'`);
      scopeAuthorized = false;
    }
  }

  const promotable = Boolean(finding) && Boolean(parsedHypothesis) && reasonCodes.length === 0 && scopeAuthorized;
  const status = promotable ? "PASS" : !scopeAuthorized ? "SCOPE_VIOLATION" : "INCONCLUSIVE";

  const res: OperationResult = {
    schemaVersion: OPERATION_RESULT_SCHEMA,
    requestId,
    operation: "cdas_validate_finding",
    sourceBinding: current,
    status,
    reasonCodes,
    findingIds: [args.finding_id],
    evidenceIds: finding?.evidence.map((e) => e.evidence_id) ?? [],
    artifactDigests: {},
    freshness: "CURRENT",
    limitations,
    details: {
      promotableToPoC: promotable,
      hypothesisEvaluated: parsedHypothesis,
      targetScopeValid: scopeAuthorized,
    },
  };

  return { ok: status === "PASS", text: operationJson(args.root, res) };
}

// -------------------------------------------------------------
// 2. cdas_run_poc
// -------------------------------------------------------------
export interface RunPocArgs {
  root: string;
  poc: unknown;
  sandbox_config_path?: string | undefined;
  skip_probe_for_tests?: boolean | undefined;
}

export async function runPocTool(args: RunPocArgs): Promise<Reply> {
  const bad = rootCheck(args.root);
  if (bad) return bad;

  const requestId = nextRequestId("poc", args);
  const current = detectSourceModeAndDigest(args.root);

  let rawPoc = args.poc;
  if (typeof rawPoc === "string") {
    try {
      rawPoc = JSON.parse(rawPoc);
    } catch (e) { logSwallowed("stage12.run_poc_tool_failed", e, {}, "INFO");
      return { ok: false, text: "INVALID_ARGUMENT: poc must be valid JSON" };
    }
  }

  const parsed = PocSchema.safeParse(rawPoc);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `poc.${i.path.join(".") || "(root)"}: ${i.message}`);
    const res: OperationResult = {
      schemaVersion: OPERATION_RESULT_SCHEMA,
      requestId,
      operation: "cdas_run_poc",
      sourceBinding: current,
      status: "REJECTED",
      reasonCodes: ["INVALID_ARGUMENT"],
      findingIds: typeof (rawPoc as Record<string, unknown>)?.findingId === "string" ? [(rawPoc as Record<string, unknown>).findingId as string] : [],
      evidenceIds: [],
      artifactDigests: {},
      freshness: "CURRENT",
      limitations: issues,
      details: { errors: issues },
    };
    return { ok: false, text: operationJson(args.root, res) };
  }

  const receipt = await executePoc(parsed.data, {
    root: args.root,
    currentSourceDigest: current.sourceDigest,
    sandboxConfigFile: args.sandbox_config_path ?? null,
    skipProbeForTests: args.skip_probe_for_tests,
  });

  const res: OperationResult = {
    schemaVersion: OPERATION_RESULT_SCHEMA,
    requestId,
    operation: "cdas_run_poc",
    sourceBinding: current,
    status:
      receipt.status === "PASS"
        ? "PASS"
        : receipt.status === "FAIL"
          ? "FAIL"
          : receipt.status === "CONTAINMENT_UNAVAILABLE"
            ? "CONTAINMENT_UNAVAILABLE"
            : receipt.status === "TIMEOUT"
              ? "FAIL"
              : "INCONCLUSIVE",
    reasonCodes: receipt.reasons,
    findingIds: [receipt.findingId],
    evidenceIds: receipt.e5Awarded ? [`evidence-e5-${receipt.receiptId}`] : [],
    artifactDigests: { receipt: sha256Hex(canonicalJson(receipt)) },
    freshness: receipt.reasons.includes("SOURCE_DIGEST_MISMATCH") ? "STALE" : "CURRENT",
    limitations: receipt.cleanup_status === "FAILED" ? ["CLEANUP_FAILED"] : [],
    details: receipt,
  };

  return { ok: receipt.status === "PASS" || receipt.status === "FAIL", text: operationJson(args.root, res) };
}

// -------------------------------------------------------------
// 4. cdas_chain_findings
// -------------------------------------------------------------
export interface ChainFindingsArgs {
  root: string;
  chain_id: string;
  finding_ids: string[];
  proposed_edges: { from: string; to: string; prerequisite_reason: string }[];
  authorization_id: string;
  target_ids: string[];
  source_digest?: string | undefined;
}

export async function chainFindingsTool(args: ChainFindingsArgs): Promise<Reply> {
  const bad = rootCheck(args.root);
  if (bad) return bad;

  const requestId = nextRequestId("chain", args);
  const current = detectSourceModeAndDigest(args.root);

  const req = {
    chainId: args.chain_id,
    sourceBinding: {
      mode: current.mode,
      sourceDigest: args.source_digest ?? current.sourceDigest,
    },
    scope: {
      authorizationId: args.authorization_id,
      targetIds: args.target_ids,
    },
    findingIds: args.finding_ids,
    proposedEdges: args.proposed_edges.map((e) => ({
      from: e.from,
      to: e.to,
      prerequisiteReason: e.prerequisite_reason,
    })),
  };

  const chainResult = evaluateFindingChain(req, {
    findingsMap: findingsStore,
    currentSourceDigest: current.sourceDigest,
  });

  const res: OperationResult = {
    schemaVersion: OPERATION_RESULT_SCHEMA,
    requestId,
    operation: "cdas_chain_findings",
    sourceBinding: current,
    status: chainResult.status === "PASS" ? "PASS" : chainResult.status === "CYCLE_DETECTED" ? "CYCLE_DETECTED" : chainResult.status === "SCOPE_VIOLATION" ? "SCOPE_VIOLATION" : chainResult.status === "LIMIT_EXCEEDED" ? "LIMIT_EXCEEDED" : "REJECTED",
    reasonCodes: chainResult.reasons,
    findingIds: chainResult.findingIds,
    evidenceIds: chainResult.edges.map((e) => e.evidenceId).filter((e): e is string => Boolean(e)),
    artifactDigests: { chainResult: sha256Hex(canonicalJson(chainResult)) },
    freshness: "CURRENT",
    limitations: chainResult.limitations,
    details: chainResult,
  };

  return { ok: chainResult.status === "PASS", text: operationJson(args.root, res) };
}
