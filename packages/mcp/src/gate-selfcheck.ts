import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { generateEd25519KeyPair, renderTrustedReviewDisplay, resolveReleaseCandidate, signDecisionPayload, type ReleasePolicy, type SignedDecisionPayload } from "@cdas/release";
import { DESIGN_REGISTRAR_TOKEN, designReceiptRegistry, type DesignEvaluationReceipt } from "@cdas/design";
import { resolveCacheRoot } from "./cache-root.js";
import { logEvent } from "./run-log.js";
import type { SweepEntry, SweepRegistration } from "./test-sweep.js";
import { logSwallowed, systemClock } from "@cdas/core";

/**
 * Task 6 (user): the five human-gate tools must return a VALID answer in the end-to-end run, not FAIL on invented ids.
 *
 * What this does, and what it deliberately does not do:
 *  - It builds a throwaway release folder under <cache root>/sweep-gate/<stamp> (never inside the reviewed project) with a
 *    policy that enrols three throwaway Ed25519 keys generated for this one run. The private keys live only in memory.
 *  - It walks the real tools in order: request -> (sign here, with the throwaway reviewer key) -> submit -> get receipt ->
 *    verify -> revoke -> verify again. Every call goes through the registered tool, so the real validation runs.
 *  - The decision is always REFUSED, so no release is ever authorized. The throwaway policy is not the project's policy and
 *    its keys are not a real person's: the answer proves the gate's machinery works on this build, nothing more, and it
 *    never stands in for a human decision. The receipt is revoked at the end.
 */

const EXPECTED_STATUS: Record<string, string> = {
  cdas_request_human_decision: "REQUESTED",
  cdas_submit_human_decision: "REFUSED",
  cdas_verify_release_authorization: "REFUSED",
  cdas_get_decision_receipt: "REFUSED",
  cdas_revoke_decision: "REVOKED",
};
const DIG = (c: string): string => c.repeat(64);

const textOf = (r: unknown): string => (r as { content?: Array<{ type?: string; text?: string }> } | null)?.content?.find((c) => c.type === "text")?.text ?? "";
const parse = (r: unknown): Record<string, unknown> => { try { return JSON.parse(textOf(r)) as Record<string, unknown>; } catch (e) { logSwallowed("gate_selfcheck.parse_failed", e, {}, "INFO");  return {}; } };
const str = (v: unknown): string | undefined => (typeof v === "string" && v.length > 0 ? v : undefined);

export const GATE_TOOLS = [
  "cdas_request_human_decision", "cdas_submit_human_decision", "cdas_verify_release_authorization", "cdas_get_decision_receipt", "cdas_revoke_decision",
] as const;

export interface GateSelfCheckEnvironmentExport {
  schema: string;
  digest: string;
  source_digest: string;
  binding: string;
  value: { units?: Array<{ ecosystem?: string; manifest?: string; declarations?: unknown[] }>; repo_declarations?: unknown[]; uncovered_sources?: unknown[] };
}

export async function runGateSelfCheck(tools: SweepRegistration[], env: NodeJS.ProcessEnv = process.env, environmentExport?: GateSelfCheckEnvironmentExport): Promise<SweepEntry[]> {
  const by = new Map(tools.map((t) => [t.name, t]));
  const out: SweepEntry[] = [];
  const label = `self-check with throwaway keys and a throwaway policy; decision is always REFUSED, nothing is released${environmentExport ? `; review DEDE export ${environmentExport.digest}` : ""}`;
  const missing = GATE_TOOLS.filter((n) => !by.has(n));
  if (missing.length) return GATE_TOOLS.filter(tool => by.has(tool)).map(tool => ({ tool, status: "NOT_RUN", reason: `Self-check requires registered tools: ${missing.join(", ")}`, invoked: false, returned: false, selfCheck: true }));

  const stamp = systemClock.nowIso().replace(/[^0-9]/g, "").slice(0, 14) + "-" + randomUUID();
  const releaseDir = join(resolveCacheRoot(env), "sweep-gate", `${stamp}-${process.pid}`);
  const bad = (tool: string, why: string): void => { out.push({ tool, status: "ERROR", reason: why, selfCheck: true, invoked: true, returned: false }); logEvent("sweep.gate.step_failed", { tool, why }, "WARN"); };
  const step = async (tool: string, args: Record<string, unknown>): Promise<Record<string, unknown> | null> => {
    try {
      // This gate self-check exercises only a throwaway policy and candidate. Never resolve
      // the candidate from the reviewed repository: arbitrary datasets, exports and other
      // non-code there are outside the code review subject and must not affect this check.
      const r = await by.get(tool)!.call({ root: releaseDir, release_dir: releaseDir, ...args });
      const j = parse(r);
      const status = str(j.status);
      if (!status || status !== EXPECTED_STATUS[tool]) {
        // A refusal of a REFUSED decision (verify) is reported by the tool as an error result but is the correct, valid answer: judged by its status, not the flag.
        bad(tool, `unexpected answer: ${textOf(r).replace(/\s+/g, " ").slice(0, 200)}`);
        out.at(-1)!.returned = true;
        return null;
      }
      out.push({ tool, status: "COMPLETED", headline: status, selfCheck: true, invoked: true, returned: true, evidenceSha256: createHash("sha256").update(textOf(r)).digest("hex") });
      return j;
    } catch (e) { logSwallowed("gate_selfcheck.step_failed", e, {}, "INFO");  bad(tool, e instanceof Error ? e.message : String(e)); return null; }
  };

  let reviewer, admin1, admin2;
  try {
    mkdirSync(releaseDir, { recursive: true });
    reviewer = generateEd25519KeyPair(); admin1 = generateEd25519KeyPair(); admin2 = generateEd25519KeyPair();
    const enrol = (key_id: string, principal_id: string, role: "SECURITY_ADMIN" | "RELEASE_OFFICER", k: { publicKeySpkiDerB64: string }) => ({
      key_id, principal_id, role, algorithm: "Ed25519" as const, public_key_spki_der_b64: k.publicKeySpkiDerB64,
      enrolled_at: "2026-01-01T00:00:00.000Z", expires_at: "2030-01-01T00:00:00.000Z", status: "ACTIVE" as const,
    });
    const policy: ReleasePolicy = {
      schema: "cdas.release_policy.v1", policy_id: "POL-SWEEP-SELFCHECK", version: 1, prev_policy_digest: null,
      target_environments: ["STAGING"], mandatory_hard_gates: ["ARCHITECTURE_CONSTRAINTS"], non_waivable_gates: ["ARCHITECTURE_CONSTRAINTS"],
      challenge_ttl_seconds: 900, receipt_ttl_seconds: 86400, clock_skew_tolerance_seconds: 30,
      enrolled_keys: [enrol("ADMIN-01", "sweep-admin-1", "SECURITY_ADMIN", admin1), enrol("ADMIN-02", "sweep-admin-2", "SECURITY_ADMIN", admin2), enrol("REV-01", "sweep-reviewer", "RELEASE_OFFICER", reviewer)],
      admin_quorum_required: 2,
    };
    writeFileSync(join(releaseDir, "policy.json"), JSON.stringify(policy, null, 2));
  } catch (e) { logSwallowed("gate_selfcheck.enrol_failed", e);
    const why = `the throwaway release folder could not be prepared: ${e instanceof Error ? e.message : String(e)}`;
    return GATE_TOOLS.map((tool) => ({ tool, status: "ERROR", reason: why, selfCheck: true, invoked: false, returned: false, eventId: `${stamp}:setup`, causedBy: `${stamp}:setup` }));
  }

  const candidate_id = `SWEEP-SELFCHECK-${stamp}`;
  // Stage 14 only accepts a Stage 13 receipt that is in the trusted registry. The real design evaluation does not register one at run time,
  // so a clearly labelled receipt is registered for this self-check only. It binds only the throwaway policy, candidate id and keys (the
  // project has no say in any of them, and the decision sent is REFUSED), and it is revoked in the registry at the end.
  const s13Id = `SWEEP-SELFCHECK-S13-${stamp}`;
  let s13Digest: string;
  try {
    // The self-check has its own isolated root. It must not read or make assertions about
    // the reviewed project; project-specific gates run in their own review stages.
    const gatesClean = true;
    const configDigest = DIG("3");
    const cand = resolveReleaseCandidate({ root: releaseDir, candidateId: candidate_id, targetEnvironment: "STAGING", stage13ReceiptId: s13Id, stage13ReceiptDigest: DIG("1"), artifactDigest: DIG("2"), configDigest }).candidate;
    const receipt: DesignEvaluationReceipt = {
      schema: "cdas.design_evaluation_receipt.v1", receipt_id: s13Id, created_at: systemClock.nowIso(), source_digest: cand.source_snapshot_digest,
      tool: "cdas.design@stage-13", hard_gates: { clean: gatesClean, results: [{ gate_id: "ARCHITECTURE_CONSTRAINTS", status: "PASS", reason: "Self-check receipt for the throwaway policy only; it asserts nothing about the project", findings: [] }] },
      raw_metrics: { modules: [], overall: { total_modules: 0, avg_instability: 0, max_cyclomatic_complexity: 0, avg_change_amplification: 0, dependency_depth: 0,
        attack_surface: { total_endpoints: 0, unverified_endpoints: 0, total_consumers: 0, trust_boundary_crossings: 0, unresolved_flows: 0, raw_score: 0, normalized_score: 0 } } },
      complexity_budgets: { clean: true, evaluations: [] },
      failure_paths: { clean: true, completeness: "EXHAUSTIVE", paths_enumerated: 0, unhandled_critical_paths: 0, category_coverage: {} },
      alternatives_comparison: { status: "NOT_PERFORMED", reason: null, selected_alternative: null, alternatives: [] },
      fitness: { scores: { correctness: 100, security: 100, reliability: 100, changeability: 100, complexity: 100, performance: 100, consistency: 100, weighted_total: 100 }, status: "PASS" },
      overall_result: gatesClean ? "PASS" : "FAIL", releaseAuthorization: "BLOCKED_PENDING_STAGE_14",
    };
    s13Digest = designReceiptRegistry.registerReceipt(receipt, DESIGN_REGISTRAR_TOKEN);
  } catch (e) { logSwallowed("gate_selfcheck.enrol_failed_2", e);
    const why = `the self-check Stage 13 receipt could not be registered: ${e instanceof Error ? e.message : String(e)}`;
    return GATE_TOOLS.map((tool) => ({ tool, status: "ERROR", reason: why, selfCheck: true, invoked: false, returned: false, eventId: `${stamp}:setup`, causedBy: `${stamp}:setup` }));
  }
  try {
  const req = await step("cdas_request_human_decision", {
    candidate_id, target_environment: "STAGING", release_scope: "REPO", decision: "REFUSED",
    justification: "End-to-end run self-check of the human gate: a refusal only, nothing is released.",
    policy_id: "POL-SWEEP-SELFCHECK", reviewer_id: "sweep-reviewer", public_key_id: "REV-01",
    stage13_receipt_id: s13Id, stage13_receipt_digest: s13Digest, artifact_digest: DIG("2"), config_digest: DIG("3"),
  });
  const details = req?.details as { challenge?: { challenge_id?: string }; decision_request?: Parameters<typeof renderTrustedReviewDisplay>[0] } | undefined;
  const challengeId = details?.challenge?.challenge_id;
  const decisionReq = details?.decision_request;
  let receiptId: string | undefined;
  if (req && challengeId && decisionReq) {
    const payload: SignedDecisionPayload = {
      schema: "cdas.signed_decision_payload.v1", decision_request: decisionReq,
      review_display_hash: renderTrustedReviewDisplay(decisionReq).review_display_hash, signed_at: systemClock.nowIso(),
    };
    const { signatureB64 } = signDecisionPayload(payload, reviewer!.privateKeyPkcs8DerB64);
    const sub = await step("cdas_submit_human_decision", { challenge_id: challengeId, payload, signature: signatureB64 });
    receiptId = str(sub?.receiptId);
  } else if (req) bad("cdas_submit_human_decision", "the request answered without a challenge to sign");
  else out.push({ tool: "cdas_submit_human_decision", status: "NOT_RUN", reason: "the request step did not succeed, so there is no challenge to submit", selfCheck: true, invoked: false, returned: false, causedBy: "cdas_request_human_decision" });

  if (receiptId) {
    await step("cdas_get_decision_receipt", { receipt_id: receiptId });
    await step("cdas_verify_release_authorization", { candidate_id, receipt_id: receiptId, expected_environment: "STAGING" });
    await step("cdas_revoke_decision", { receipt_id: receiptId, revoked_by: "ADMIN-01", revocation_reason: "End-to-end run self-check finished; the throwaway receipt is withdrawn." });
  } else for (const n of ["cdas_get_decision_receipt", "cdas_verify_release_authorization", "cdas_revoke_decision"]) {
    if (!out.some((e) => e.tool === n)) out.push({ tool: n, status: "NOT_RUN", reason: "the submit step produced no receipt id", selfCheck: true, invoked: false, returned: false, causedBy: "cdas_submit_human_decision" });
  }
  } finally { try { designReceiptRegistry.revokeReceipt(s13Id, "self-check finished"); } catch (e) { logSwallowed("gate_selfcheck.enrol_failed", e); /* already gone */ } }
  logEvent("sweep.gate.done", { releaseDir, context: label, steps: out.map((e) => `${e.tool}:${e.status}`) }, out.some((e) => e.status !== "COMPLETED") ? "WARN" : "INFO");
  return out;
}
