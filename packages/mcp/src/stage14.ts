import { closeSync, existsSync, lstatSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { z } from "zod";
import {
  canonicalJson,
  hashJson,
  sha256Hex,
  systemClock,
  type Clock, logSwallowed, readJsonBounded } from "@cdas/core";
import {
  type DecisionRequest,
  type SignedDecisionPayload,
  type DecisionReceipt,
  type Waiver,
  type DecisionChallenge,
  type ReleasePolicy,
  SignedDecisionPayloadSchema,
  WaiverSchema,
  ReleasePolicySchema,
  PolicyAdminError,
  DurableReleaseJournal,
  DecisionRegistry,
  PolicyManager,
  resolveReleaseCandidate,
  buildDirectoryManifest,
  renderTrustedReviewDisplay,
  verifyReleaseAuthorization,
  verifyDecisionPayloadSignature,
  computeSignedPayloadDigest,
  computeWaiversDigest,
  generateChallengeNonce,
  isZeroDigest,
  DOMAIN_SEPARATION_PREFIX,
} from "@cdas/release";
import {
  designReceiptRegistry,
  computeReceiptDigest as computeStage13ReceiptDigest,
} from "@cdas/design";
import { buildSourceManifest } from "@cdas/store";
import { PYTHON_SHEBANG } from "@cdas/repo-intel";
import { runLogLogger } from "./run-log.js";

export const OPERATION_RESULT_SCHEMA = "cdas.operation_result.v1" as const;

export const PYTHON_ARCHITECTURE_COVERAGE_GATE = "GATE_PYTHON_ARCHITECTURE_COVERAGE";
/**
 * True when the candidate contains Python source: a Python extension, or (with `readHead`) an extension-less file whose
 * first line is a Python shebang, matching the Stage 4a content refinement.
 */
export function hasPythonSourcePath(paths: readonly string[], readHead?: (path: string) => string | null): boolean {
  return paths.some((path) => /\.(py|pyi|pyw|ipynb)$/i.test(path)
    || (readHead !== undefined && !/\.[^/.]+$/.test(path) && PYTHON_SHEBANG.test((readHead(path) ?? "").split(/\r?\n/, 1)[0] ?? "")));
}

/** First 256 bytes of a regular file under `root`; symlinks and unreadable entries yield null (never followed). */
export function readRegularFileHead(root: string, path: string): string | null {
  try {
    const full = join(root, path);
    if (!lstatSync(full).isFile()) return null;
    const fd = openSync(full, "r");
    try { const buf = Buffer.alloc(256); return buf.subarray(0, readSync(fd, buf, 0, 256, 0)).toString("utf8"); } finally { closeSync(fd); }
  } catch (e) { logSwallowed("stage14.read_regular_file_head_failed", e, {}, "INFO"); return null; }
}
export function mandatoryGateIds(configured: readonly string[], hasPythonSource: boolean): string[] {
  const gates = new Set(configured);
  if (hasPythonSource) gates.add(PYTHON_ARCHITECTURE_COVERAGE_GATE);
  return [...gates];
}

export type Reply = { ok: true; text: string } | { ok: false; text: string };

function nextRequestId(op: string, input: unknown): string {
  return `req-${op}-${hashJson(input).slice(0, 12)}`;
}

function rootCheck(root: string): Reply | null {
  if (!isAbsolute(root)) {
    return {
      ok: false,
      text: `INVALID_ARGUMENT: root must be an absolute path, got '${root}'`,
    };
  }
  if (!existsSync(root)) {
    return {
      ok: false,
      text: `INVALID_ARGUMENT: root '${root}' does not exist`,
    };
  }
  return null;
}

export function loadPolicy(policyPath: string): ReleasePolicy {
  if (!existsSync(policyPath)) {
    throw new PolicyAdminError(
      `POLICY_UNINITIALIZED: Release policy not found at '${policyPath}'. System must be explicitly enrolled and bootstrapped by authorized administrators before operation.`
    );
  }
  const raw = readJsonBounded(policyPath);
  return ReleasePolicySchema.parse(raw);
}

export interface ReleaseContext {
  journal: DurableReleaseJournal;
  registry: DecisionRegistry;
  policyManager: PolicyManager;
}

const contextCache = new Map<string, ReleaseContext>();

export function getReleaseContext(
  root: string,
  releaseDir?: string,
  clock: Clock = systemClock
): ReleaseContext {
  const dir = releaseDir ?? join(root, ".cdas", "release");
  let ctx = contextCache.get(dir);
  if (!ctx) {
    const journal = new DurableReleaseJournal(dir, clock);
    const registry = new DecisionRegistry(journal, clock);
    const policyFile = join(dir, "policy.json");
    const policy = loadPolicy(policyFile);
    const policyManager = new PolicyManager(policy, clock);
    ctx = { journal, registry, policyManager };
    contextCache.set(dir, ctx);
  }
  return ctx;
}

export function clearReleaseContextCache(): void {
  contextCache.clear();
}

// ---------------------------------------------------------------------------
// 1. cdas_request_human_decision
// ---------------------------------------------------------------------------

export const requestHumanDecisionSpec = {
  root: z.string().min(1).describe("Absolute path of the repository root."),
  candidate_id: z.string().min(1).describe("Candidate identifier to authorize."),
  target_environment: z
    .enum(["PRODUCTION", "STAGING", "INTERNAL", "DEV"])
    .describe("Target environment."),
  release_scope: z
    .string()
    .min(1)
    .describe("Release scope (e.g. 'REPO' or 'COMPONENT:pkg')."),
  decision: z
    .enum(["AUTHORIZED", "REFUSED"])
    .describe("Proposed decision to submit for human signing."),
  justification: z
    .string()
    .min(10)
    .describe("Detailed human justification (min 10 chars)."),
  policy_id: z.string().min(1).describe("Release policy ID."),
  reviewer_id: z.string().min(1).describe("Enrolled reviewer identifier."),
  public_key_id: z.string().min(1).describe("Enrolled Ed25519 public key ID."),
  stage13_receipt_id: z.string().optional().describe("Stage 13 receipt ID."),
  stage13_receipt_digest: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional()
    .describe("Digest of Stage 13 receipt."),
  artifact_digest: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional()
    .describe("Digest of compiled deployment artifact."),
  config_digest: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional()
    .describe("Digest of configuration files (computed from .cdas or root config if omitted)."),
  waivers: z
    .array(z.any())
    .optional()
    .describe("Optional waivers applicable to this decision."),
  ttl_seconds: z
    .number()
    .int()
    .positive()
    .max(3600)
    .optional()
    .describe("Ephemeral challenge TTL in seconds (default 900 = 15m)."),
  release_dir: z
    .string()
    .optional()
    .describe("Optional override directory for release WAL journal and state."),
};

export async function requestHumanDecisionTool(
  args: z.infer<z.ZodObject<typeof requestHumanDecisionSpec>>,
  clock: Clock = systemClock
): Promise<Reply> {
  const err = rootCheck(args.root);
  if (err) return err;

  const reqId = nextRequestId("req-human-decision", args);
  try {
    const { registry, policyManager } = getReleaseContext(
      args.root,
      args.release_dir,
      clock
    );

    if (!args.stage13_receipt_id || args.stage13_receipt_id === "NONE") {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_request_human_decision",
          status: "FAIL",
          reasonCodes: ["MISSING_STAGE13_RECEIPT_ID", "stage13_receipt_id is required"],
        }),
      };
    }

    let s13Digest = args.stage13_receipt_digest;
    const s13Val = designReceiptRegistry.validateReceipt(args.stage13_receipt_id);
    if (!s13Val.ok) {
      if (s13Val.code === "REVOKED_EVIDENCE_RECEIPT") {
        return {
          ok: false,
          text: canonicalJson({
            schemaVersion: OPERATION_RESULT_SCHEMA,
            requestId: reqId,
            operation: "cdas_request_human_decision",
            status: "FAIL",
            reasonCodes: ["STAGE13_RECEIPT_REVOKED", s13Val.reason ?? "Stage 13 receipt is revoked"],
          }),
        };
      }
    }

    if (!s13Digest) {
      if (s13Val.ok && s13Val.record) {
        s13Digest = sha256Hex(canonicalJson(s13Val.record.receipt));
      } else {
        return {
          ok: false,
          text: canonicalJson({
            schemaVersion: OPERATION_RESULT_SCHEMA,
            requestId: reqId,
            operation: "cdas_request_human_decision",
            status: "FAIL",
            reasonCodes: ["STAGE13_RECEIPT_NOT_FOUND", "stage13_receipt_digest must be provided or stage13_receipt_id must be registered"],
          }),
        };
      }
    }

    let artifactDigest = args.artifact_digest;
    if (artifactDigest && isZeroDigest(artifactDigest)) {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_request_human_decision",
          status: "FAIL",
          reasonCodes: ["ZERO_DIGEST_FORBIDDEN", "artifact_digest cannot be zero-filled"],
        }),
      };
    }
    if (!artifactDigest) {
      const distPath = join(args.root, "dist");
      if (existsSync(distPath)) {
        const stat = statSync(distPath);
        if (stat.isDirectory()) {
          const entries = buildDirectoryManifest(distPath, undefined, { includeNonCodeFiles: true });
          artifactDigest = sha256Hex(canonicalJson(entries));
        } else {
          artifactDigest = sha256Hex(readFileSync(distPath));
        }
      } else {
        return {
          ok: false,
          text: canonicalJson({
            schemaVersion: OPERATION_RESULT_SCHEMA,
            requestId: reqId,
            operation: "cdas_request_human_decision",
            status: "FAIL",
            reasonCodes: [
              "MISSING_ARTIFACT_DIGEST",
              "artifact_digest must be provided or authentic dist/ artifact must exist in repository root",
            ],
          }),
        };
      }
    }

    let configDigest = args.config_digest;
    if (configDigest && isZeroDigest(configDigest)) {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_request_human_decision",
          status: "FAIL",
          reasonCodes: ["ZERO_DIGEST_FORBIDDEN", "config_digest cannot be zero-filled"],
        }),
      };
    }
    if (!configDigest) {
      const policyPath = join(args.root, ".cdas", "release", "policy.json");
      if (existsSync(policyPath)) {
        configDigest = sha256Hex(readFileSync(policyPath));
      } else {
        const pkgJson = join(args.root, "package.json");
        if (existsSync(pkgJson)) {
          configDigest = sha256Hex(readFileSync(pkgJson));
        } else {
          return {
            ok: false,
            text: canonicalJson({
              schemaVersion: OPERATION_RESULT_SCHEMA,
              requestId: reqId,
              operation: "cdas_request_human_decision",
              status: "FAIL",
              reasonCodes: [
                "MISSING_CONFIG_DIGEST",
                "config_digest must be provided or policy.json/package.json must exist in repository",
              ],
            }),
          };
        }
      }
    }

    // Resolve candidate to ensure binding is current and valid
    const { candidate } = resolveReleaseCandidate({
      root: args.root,
      candidateId: args.candidate_id,
      targetEnvironment: args.target_environment,
      scope: args.release_scope,
      stage13ReceiptId: args.stage13_receipt_id,
      stage13ReceiptDigest: s13Digest,
      artifactDigest,
      configDigest,
      clock,
    });

    // Check policy and reviewer enrollment
    const policy = policyManager.getPolicy();
    let enrolledKey;
    try {
      enrolledKey = policyManager.resolveEnrolledKey(
        args.public_key_id,
        "RELEASE_OFFICER"
      );
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      runLogLogger.event("mcp.request_human_decision.key_not_enrolled", { error: msg }, "WARN");
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_request_human_decision",
          status: "FAIL",
          reasonCodes: ["KEY_NOT_ACTIVE_OR_ENROLLED", msg],
          details: {
            public_key_id: args.public_key_id,
            error: msg,
          },
        }),
      };
    }

    // Parse and validate waivers
    const parsedWaivers: Waiver[] = [];
    if (args.waivers && args.waivers.length > 0) {
      for (const w of args.waivers) {
        const pw = WaiverSchema.safeParse(w);
        if (!pw.success) {
          return {
            ok: false,
            text: canonicalJson({
              schemaVersion: OPERATION_RESULT_SCHEMA,
              requestId: reqId,
              operation: "cdas_request_human_decision",
              status: "FAIL",
              reasonCodes: ["INVALID_WAIVER_SCHEMA"],
              details: { error: pw.error.message },
            }),
          };
        }
        if (policy.non_waivable_gates.includes(pw.data.gate_id)) {
          return {
            ok: false,
            text: canonicalJson({
              schemaVersion: OPERATION_RESULT_SCHEMA,
              requestId: reqId,
              operation: "cdas_request_human_decision",
              status: "FAIL",
              reasonCodes: ["NON_WAIVABLE_VIOLATION", `Gate '${pw.data.gate_id}' is non-waivable under active policy`],
            }),
          };
        }
        parsedWaivers.push(pw.data);
      }
    }

    const ttl = args.ttl_seconds ?? policy.challenge_ttl_seconds;
    const nowIso = clock.nowIso();
    const expiresAt = new Date(
      Date.parse(nowIso) + ttl * 1000
    ).toISOString();

    const challengeId = `CHAL-${generateChallengeNonce().slice(0, 16).toUpperCase()}`;
    const nonce = generateChallengeNonce();

    // Prepare human decision request payload
    const decisionRequest: DecisionRequest = {
      schema: "cdas.decision_request.v1",
      challenge_id: challengeId,
      candidate_id: candidate.candidate_id,
      source_mode: candidate.source_mode,
      source_snapshot_digest: candidate.source_snapshot_digest,
      stage13_receipt_id: candidate.stage13_receipt_id,
      stage13_receipt_digest: candidate.stage13_receipt_digest,
      artifact_digest: candidate.artifact_digest,
      config_digest: candidate.config_digest,
      target_environment: candidate.target_environment,
      release_scope: candidate.release_scope,
      decision: args.decision,
      justification: args.justification,
      waivers: parsedWaivers,
      waivers_digest: computeWaiversDigest(parsedWaivers),
      policy_id: policy.policy_id,
      policy_version: policy.version,
      policy_digest: policyManager.getPolicyDigest(),
      reviewer_id: args.reviewer_id,
      public_key_id: enrolledKey.key_id,
      nonce,
      expires_at: expiresAt,
    };

    // Derive canonical trusted review display model directly from decision request fields
    const trustedDisplay = renderTrustedReviewDisplay(decisionRequest);
    const reviewDisplayHash = trustedDisplay.review_display_hash;

    // Create fresh single-use decision challenge bound to canonical review display hash
    const challenge: DecisionChallenge = {
      schema: "cdas.decision_challenge.v1",
      challenge_id: challengeId,
      candidate_id: candidate.candidate_id,
      source_snapshot_digest: candidate.source_snapshot_digest,
      stage13_receipt_id: candidate.stage13_receipt_id,
      stage13_receipt_digest: candidate.stage13_receipt_digest,
      artifact_digest: candidate.artifact_digest,
      config_digest: candidate.config_digest,
      policy_digest: policyManager.getPolicyDigest(),
      target_environment: candidate.target_environment,
      nonce,
      created_at: nowIso,
      expires_at: expiresAt,
      review_display_hash: reviewDisplayHash,
    };

    registry.registerChallenge(challenge);

    return {
      ok: true,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_request_human_decision",
        status: "REQUESTED",
        reasonCodes: ["CHALLENGE_ISSUED"],
        challengeId: challenge.challenge_id,
        sourceBinding: {
          mode: candidate.source_mode,
          sourceDigest: candidate.source_snapshot_digest,
        },
        details: {
          challenge,
          decision_request: decisionRequest,
          trusted_review_display: trustedDisplay,
          human_signing_instructions:
            "Sign canonical JSON of SignedDecisionPayload with Ed25519 key prepended by '" +
            DOMAIN_SEPARATION_PREFIX +
            "'.",
        },
      }),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    runLogLogger.event("mcp.request_human_decision.failed", { error: msg }, "WARN");
    return {
      ok: false,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_request_human_decision",
        status: "FAIL",
        reasonCodes: ["REQUEST_ERROR", msg],
        details: { error: msg },
      }),
    };
  }
}

// ---------------------------------------------------------------------------
// 2. cdas_submit_human_decision
// ---------------------------------------------------------------------------

export const submitHumanDecisionSpec = {
  root: z.string().min(1).describe("Absolute path of repository root."),
  challenge_id: z.string().min(1).describe("Active challenge identifier."),
  payload: z.any().describe("Canonical SignedDecisionPayload object."),
  signature: z
    .string()
    .min(1)
    .describe(
      "Base64-encoded Ed25519 signature over DOMAIN_SEPARATION_PREFIX + canonicalJson(payload)."
    ),
  stage13_receipt_id: z
    .string()
    .optional()
    .describe("Optional Stage 13 receipt ID."),
  stage13_receipt: z
    .any()
    .optional()
    .describe("Optional verified Stage 13 DesignEvaluationReceipt object."),
  release_dir: z
    .string()
    .optional()
    .describe("Optional override directory for release state."),
};

export async function submitHumanDecisionTool(
  args: z.infer<z.ZodObject<typeof submitHumanDecisionSpec>>,
  clock: Clock = systemClock
): Promise<Reply> {
  const err = rootCheck(args.root);
  if (err) return err;

  const reqId = nextRequestId("submit-human-decision", args);
  try {
    const { journal, registry, policyManager } = getReleaseContext(
      args.root,
      args.release_dir,
      clock
    );

    // 1. Strict schema validation of payload
    const parsedPayload = SignedDecisionPayloadSchema.safeParse(args.payload);
    if (!parsedPayload.success) {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: ["INVALID_SIGNED_DECISION_PAYLOAD"],
          details: { error: parsedPayload.error.message },
        }),
      };
    }
    const payload: SignedDecisionPayload = parsedPayload.data;
    const req = payload.decision_request;

    // 1b. Check for zero-filled placeholder digests
    if (
      isZeroDigest(req.source_snapshot_digest) ||
      isZeroDigest(req.stage13_receipt_digest) ||
      isZeroDigest(req.artifact_digest) ||
      isZeroDigest(req.config_digest)
    ) {
      const reasonCodes = ["ZERO_DIGEST_FORBIDDEN"];
      if (isZeroDigest(req.stage13_receipt_digest)) {
        reasonCodes.push("STAGE13_RECEIPT_DIGEST_MISMATCH");
      }
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes,
        }),
      };
    }

    // 2. Verify challenge ID matches payload
    if (req.challenge_id !== args.challenge_id) {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: ["CHALLENGE_ID_MISMATCH"],
        }),
      };
    }

    // 3. Retrieve active challenge
    let challenge: DecisionChallenge;
    try {
      challenge = registry.getChallenge(args.challenge_id);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      const isReplay =
        msg.toLowerCase().includes("consumed") || msg.toLowerCase().includes("replay");
      runLogLogger.event("mcp.submit_human_decision.challenge_rejected", { error: msg, replay: isReplay }, "WARN");
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [
            isReplay ? "CHALLENGE_REPLAY_DETECTED" : "CHALLENGE_NOT_FOUND",
            msg,
          ],
          details: { error: msg },
        }),
      };
    }

    // 4. Validate reviewer enrolled key
    let enrolledKey;
    try {
      enrolledKey = policyManager.resolveEnrolledKey(
        req.public_key_id,
        "RELEASE_OFFICER"
      );
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      runLogLogger.event("mcp.submit_human_decision.reviewer_key_invalid", { error: msg }, "WARN");
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: ["REVIEWER_KEY_INVALID", msg],
        }),
      };
    }

    // 5. Verify Ed25519 digital signature
    const sigValid = verifyDecisionPayloadSignature(
      payload,
      args.signature,
      enrolledKey.public_key_spki_der_b64
    );
    if (!sigValid) {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason: "INVALID_CRYPTOGRAPHIC_SIGNATURE",
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: ["INVALID_CRYPTOGRAPHIC_SIGNATURE"],
        }),
      };
    }

    // 6. Verify Canonical Review Display Hash
    const expectedDisplay = renderTrustedReviewDisplay(req);
    if (payload.review_display_hash !== expectedDisplay.review_display_hash) {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason:
          "CANONICAL_DISPLAY_MISMATCH: Signed review_display_hash does not match canonical recomputation from decision request",
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [
            "CANONICAL_DISPLAY_MISMATCH",
            `Signed review_display_hash '${payload.review_display_hash}' does not match canonical recomputation '${expectedDisplay.review_display_hash}'`,
          ],
        }),
      };
    }

    if (challenge.review_display_hash !== payload.review_display_hash) {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason:
          "CHALLENGE_DISPLAY_MISMATCH: Challenge review_display_hash does not match signed payload",
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [
            "CHALLENGE_DISPLAY_MISMATCH",
            `Challenge review_display_hash '${challenge.review_display_hash}' does not match signed payload '${payload.review_display_hash}'`,
          ],
        }),
      };
    }

    // 7. Resolve and independently verify real Stage 13 evaluation evidence strictly via designReceiptRegistry
    const s13Val = designReceiptRegistry.validateReceipt(req.stage13_receipt_id);
    if (!s13Val.ok) {
      const code = s13Val.code === "REVOKED_EVIDENCE_RECEIPT"
        ? "STAGE13_RECEIPT_REVOKED"
        : s13Val.code === "UNKNOWN_EVIDENCE_RECEIPT"
        ? "STAGE13_RECEIPT_NOT_FOUND"
        : s13Val.code ?? "INVALID_STAGE13_RECEIPT";
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason: `${code}: ${s13Val.reason ?? "Stage 13 evaluation receipt verification failed"}`,
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [code, s13Val.reason ?? "Stage 13 receipt verification failed"],
        }),
      };
    }
    const stage13Record = s13Val.record!;

    if (stage13Record.receipt.tool !== "cdas.design@stage-13") {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason: `UNTRUSTED_EVALUATOR: tool '${stage13Record.receipt.tool}' is not 'cdas.design@stage-13'`,
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: ["UNTRUSTED_EVALUATOR", `Receipt tool '${stage13Record.receipt.tool}' is not trusted Stage 13 evaluator`],
        }),
      };
    }

    const actualS13Digest = computeStage13ReceiptDigest(stage13Record.receipt);
    if (actualS13Digest !== req.stage13_receipt_digest) {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason: `STAGE13_RECEIPT_DIGEST_MISMATCH: expected '${req.stage13_receipt_digest}', computed '${actualS13Digest}'`,
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [
            "STAGE13_RECEIPT_DIGEST_MISMATCH",
            `Stage 13 receipt digest mismatch: candidate expected '${req.stage13_receipt_digest}', actual receipt digest is '${actualS13Digest}'`,
          ],
        }),
      };
    }

    if (stage13Record.receipt.source_digest !== req.source_snapshot_digest) {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason:
          "SOURCE_SNAPSHOT_MISMATCH: Stage 13 source digest does not match decision request source snapshot",
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [
            "SOURCE_SNAPSHOT_MISMATCH",
            `Stage 13 receipt source digest '${stage13Record.receipt.source_digest}' does not match decision request source digest '${req.source_snapshot_digest}'`,
          ],
        }),
      };
    }

    // 8. Verify mandatory hard gates from Stage 13 evidence
    const activePolicy = policyManager.getPolicy();
    const stage13GateResults = stage13Record.receipt.hard_gates.results;
    const gatesEvaluated: string[] = [];
    const gateFailures: string[] = [];
    let contradictoryGates = false;

    // Python architecture coverage is mandatory whenever the bound candidate contains Python source,
    // even when a custom release policy omits the Stage 13 gate from its configured list.
    const hasPythonSource = hasPythonSourcePath(buildSourceManifest(args.root).manifest.entries.map((entry) => entry.path), (path) => readRegularFileHead(args.root, path));
    const pythonCoverageGate = PYTHON_ARCHITECTURE_COVERAGE_GATE;
    const mandatoryHardGates = mandatoryGateIds(activePolicy.mandatory_hard_gates, hasPythonSource);

    for (const mandatoryGate of mandatoryHardGates) {
      const gateMatches = stage13GateResults.filter((r) => r.gate_id === mandatoryGate);
      if (gateMatches.length === 0) {
        gateFailures.push(`${mandatoryGate} (NOT_EVALUATED_IN_STAGE13)`);
        continue;
      }
      if (gateMatches.length > 1) {
        const hasPass = gateMatches.some((r) => r.status === "PASS");
        const hasFail = gateMatches.some((r) => r.status === "FAIL");
        if (hasPass && hasFail) {
          contradictoryGates = true;
        }
      }
      const gateResult = gateMatches[0]!;
      gatesEvaluated.push(mandatoryGate);

      if (gateResult.status !== "PASS") {
        const waiver = req.waivers.find((w) => w.gate_id === mandatoryGate);
        if (mandatoryGate === pythonCoverageGate) {
          gateFailures.push(`${mandatoryGate} (NON_WAIVABLE_CONSTRAINT_VIOLATED)`);
        } else if (waiver) {
          if (activePolicy.non_waivable_gates.includes(mandatoryGate)) {
            gateFailures.push(`${mandatoryGate} (NON_WAIVABLE_CONSTRAINT_VIOLATED)`);
          }
        } else {
          gateFailures.push(`${mandatoryGate} (${gateResult.status}: ${gateResult.reason})`);
        }
      }
    }

    if (contradictoryGates) {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason: "CONTRADICTORY_GATE_RESULTS: conflicting gate statuses detected in Stage 13 receipt",
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: ["CONTRADICTORY_GATE_RESULTS"],
        }),
      };
    }

    if (gateFailures.length > 0) {
      const isNonWaivable = gateFailures.some((f) => f.includes("NON_WAIVABLE_CONSTRAINT_VIOLATED"));
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason: `MANDATORY_HARD_GATES_FAILED: ${gateFailures.join("; ")}`,
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [
            isNonWaivable ? "NON_WAIVABLE_VIOLATION" : "MANDATORY_HARD_GATES_FAILED",
            ...gateFailures,
          ],
        }),
      };
    }

    // 9. Atomically claim single-use challenge nonce
    try {
      registry.claimChallengeNonce(args.challenge_id, req.nonce);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      runLogLogger.event("mcp.submit_human_decision.replay_detected", { error: msg }, "WARN");
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: ["CHALLENGE_REPLAY_DETECTED", msg],
          details: { error: msg },
        }),
      };
    }

    // 7. Resolve live candidate identity and construct immutable DecisionReceipt
    const nowIso = clock.nowIso();
    const payloadDigest = computeSignedPayloadDigest(payload);
    const receiptId = `RCPT-${payloadDigest.slice(0, 16).toUpperCase()}`;
    const expiresAt = new Date(
      Date.parse(nowIso) + activePolicy.receipt_ttl_seconds * 1000
    ).toISOString();

    const { candidate } = resolveReleaseCandidate({
      root: args.root,
      targetEnvironment: req.target_environment,
      stage13ReceiptId: req.stage13_receipt_id,
      stage13ReceiptDigest: req.stage13_receipt_digest,
      artifactDigest: req.artifact_digest,
      configDigest: req.config_digest,
      candidateId: req.candidate_id,
      clock,
    });

    if (candidate.source_snapshot_digest !== req.source_snapshot_digest) {
      journal.appendEntry("DECISION_REFUSED", {
        challenge_id: challenge.challenge_id,
        candidate_id: req.candidate_id,
        reason: `SOURCE_SNAPSHOT_MISMATCH: Live source snapshot '${candidate.source_snapshot_digest}' does not match signed request '${req.source_snapshot_digest}' (TOCTOU race detected)`,
      });
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_submit_human_decision",
          status: "FAIL",
          reasonCodes: [
            "SOURCE_SNAPSHOT_MISMATCH",
            `Live source snapshot '${candidate.source_snapshot_digest}' does not match signed request '${req.source_snapshot_digest}'`,
          ],
        }),
      };
    }

    const receipt: DecisionReceipt = {
      schema: "cdas.decision_receipt.v1",
      receipt_id: receiptId,
      created_at: nowIso,
      expires_at: expiresAt,
      candidate: {
        candidate_id: candidate.candidate_id,
        codebase_id: candidate.codebase_id,
        source_mode: candidate.source_mode,
        source_snapshot_digest: candidate.source_snapshot_digest,
        manifest_digest: candidate.manifest_digest,
        git_commit: candidate.git_commit,
        config_digest: req.config_digest,
        stage13_receipt_id: req.stage13_receipt_id,
        stage13_receipt_digest: actualS13Digest,
        artifact_digest: req.artifact_digest,
        target_environment: candidate.target_environment,
        release_scope: candidate.release_scope,
      },
      evaluation_summary: {
        stage13_receipt_digest: actualS13Digest,
        hard_gate_pass: true,
        gates_evaluated: gatesEvaluated,
        waivers_applied: req.waivers.map((w) => w.waiver_id),
        waivers_digest: req.waivers_digest,
        policy_id: activePolicy.policy_id,
        policy_version: activePolicy.version,
        policy_digest: policyManager.getPolicyDigest(),
      },
      decision: {
        value: req.decision,
        justification: req.justification,
        reviewer_id: req.reviewer_id,
        public_key_id: enrolledKey.key_id,
        challenge_id: challenge.challenge_id,
        nonce: challenge.nonce,
        signed_payload: payload,
        signed_payload_digest: payloadDigest,
        signature_b64: args.signature,
      },
      lifecycle: {
        status: "ACTIVE",
        registered_at: nowIso,
        journal_seq: journal.getLatestSeq() + 1,
        journal_entry_hash: journal.getLatestEntryHash(),
      },
    };

    const committedReceipt = registry.commitDecisionReceipt(receipt);

    return {
      ok: true,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_submit_human_decision",
        status: req.decision,
        reasonCodes: ["RECEIPT_COMMITTED"],
        receiptId: committedReceipt.receipt_id,
        details: { receipt: committedReceipt },
      }),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    runLogLogger.event("mcp.submit_human_decision.failed", { error: msg }, "WARN");
    return {
      ok: false,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_submit_human_decision",
        status: "FAIL",
        reasonCodes: ["SUBMISSION_ERROR", msg],
        details: { error: msg },
      }),
    };
  }
}

// ---------------------------------------------------------------------------
// 3. cdas_verify_release_authorization
// ---------------------------------------------------------------------------

export const verifyReleaseAuthorizationSpec = {
  root: z.string().min(1).describe("Absolute path of repository root."),
  candidate_id: z.string().min(1).describe("Candidate ID to verify."),
  receipt_id: z.string().min(1).describe("Signed decision receipt ID."),
  expected_environment: z
    .enum(["PRODUCTION", "STAGING", "INTERNAL", "DEV"])
    .optional()
    .describe("Expected deployment environment."),
  release_dir: z
    .string()
    .optional()
    .describe("Optional override directory for release state."),
};

export async function verifyReleaseAuthorizationTool(
  args: z.infer<z.ZodObject<typeof verifyReleaseAuthorizationSpec>>,
  clock: Clock = systemClock
): Promise<Reply> {
  const err = rootCheck(args.root);
  if (err) return err;

  const reqId = nextRequestId("verify-release-auth", args);
  try {
    const { registry, policyManager } = getReleaseContext(
      args.root,
      args.release_dir,
      clock
    );

    const receipt = registry.getReceipt(args.receipt_id);
    if (!receipt) {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_verify_release_authorization",
          status: "FAIL",
          reasonCodes: ["RECEIPT_NOT_FOUND"],
          receiptId: args.receipt_id,
        }),
      };
    }

    const targetEnv =
      args.expected_environment ?? receipt.candidate.target_environment;

    // Resolve candidate to capture current codebase snapshot
    const { candidate } = resolveReleaseCandidate({
      root: args.root,
      candidateId: args.candidate_id,
      targetEnvironment: targetEnv,
      scope: receipt.candidate.release_scope,
      stage13ReceiptId: receipt.candidate.stage13_receipt_id,
      stage13ReceiptDigest: receipt.candidate.stage13_receipt_digest,
      artifactDigest: receipt.candidate.artifact_digest,
      configDigest: receipt.candidate.config_digest,
      clock,
    });

    const verifyResult = verifyReleaseAuthorization(
      candidate,
      receipt,
      policyManager,
      registry,
      { clock }
    );

    return {
      ok: verifyResult.authorized,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_verify_release_authorization",
        status: verifyResult.authorized ? "AUTHORIZED" : "REFUSED",
        reasonCodes: [verifyResult.code],
        receiptId: args.receipt_id,
        sourceBinding: {
          mode: candidate.source_mode,
          sourceDigest: candidate.source_snapshot_digest,
        },
        details: verifyResult,
      }),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    runLogLogger.event("mcp.verify_release_authorization.failed", { error: msg }, "WARN");
    return {
      ok: false,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_verify_release_authorization",
        status: "FAIL",
        reasonCodes: ["VERIFICATION_ERROR", msg],
        details: { error: msg },
      }),
    };
  }
}

// ---------------------------------------------------------------------------
// 4. cdas_get_decision_receipt
// ---------------------------------------------------------------------------

export const getDecisionReceiptSpec = {
  root: z.string().min(1).describe("Absolute path of repository root."),
  receipt_id: z.string().min(1).describe("Receipt identifier."),
  release_dir: z
    .string()
    .optional()
    .describe("Optional override directory for release state."),
};

export async function getDecisionReceiptTool(
  args: z.infer<z.ZodObject<typeof getDecisionReceiptSpec>>,
  clock: Clock = systemClock
): Promise<Reply> {
  const err = rootCheck(args.root);
  if (err) return err;

  const reqId = nextRequestId("get-receipt", args);
  try {
    const { registry } = getReleaseContext(args.root, args.release_dir, clock);
    const receipt = registry.getReceipt(args.receipt_id);
    if (!receipt) {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_get_decision_receipt",
          status: "FAIL",
          reasonCodes: ["RECEIPT_NOT_FOUND"],
          receiptId: args.receipt_id,
        }),
      };
    }

    const isRevoked = receipt.lifecycle.status === "REVOKED";
    return {
      ok: true,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_get_decision_receipt",
        status: isRevoked ? "REVOKED" : receipt.decision.value,
        reasonCodes: [isRevoked ? "RECEIPT_REVOKED" : "RECEIPT_FOUND"],
        receiptId: receipt.receipt_id,
        details: { receipt, isRevoked },
      }),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    runLogLogger.event("mcp.get_decision_receipt.failed", { error: msg }, "WARN");
    return {
      ok: false,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_get_decision_receipt",
        status: "FAIL",
        reasonCodes: ["QUERY_ERROR", msg],
        details: { error: msg },
      }),
    };
  }
}

// ---------------------------------------------------------------------------
// 5. cdas_revoke_decision
// ---------------------------------------------------------------------------

export const revokeDecisionSpec = {
  root: z.string().min(1).describe("Absolute path of repository root."),
  receipt_id: z.string().min(1).describe("Receipt identifier to revoke."),
  revoked_by: z.string().min(1).describe("Administrator identifier."),
  revocation_reason: z
    .string()
    .min(10)
    .describe("Detailed revocation reason (min 10 chars)."),
  release_dir: z
    .string()
    .optional()
    .describe("Optional override directory for release state."),
};

export async function revokeDecisionTool(
  args: z.infer<z.ZodObject<typeof revokeDecisionSpec>>,
  clock: Clock = systemClock
): Promise<Reply> {
  const err = rootCheck(args.root);
  if (err) return err;

  const reqId = nextRequestId("revoke-decision", args);
  try {
    const { registry } = getReleaseContext(args.root, args.release_dir, clock);
    const receipt = registry.getReceipt(args.receipt_id);
    if (!receipt) {
      return {
        ok: false,
        text: canonicalJson({
          schemaVersion: OPERATION_RESULT_SCHEMA,
          requestId: reqId,
          operation: "cdas_revoke_decision",
          status: "FAIL",
          reasonCodes: ["RECEIPT_NOT_FOUND"],
          receiptId: args.receipt_id,
        }),
      };
    }

    registry.revokeReceipt(
      args.receipt_id,
      args.revocation_reason,
      args.revoked_by
    );

    return {
      ok: true,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_revoke_decision",
        status: "REVOKED",
        reasonCodes: ["RECEIPT_REVOKED"],
        receiptId: args.receipt_id,
        details: {
          revoked_at: clock.nowIso(),
          revoked_by: args.revoked_by,
          reason: args.revocation_reason,
        },
      }),
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    runLogLogger.event("mcp.revoke_decision.failed", { error: msg }, "WARN");
    return {
      ok: false,
      text: canonicalJson({
        schemaVersion: OPERATION_RESULT_SCHEMA,
        requestId: reqId,
        operation: "cdas_revoke_decision",
        status: "FAIL",
        reasonCodes: ["REVOCATION_ERROR", msg],
        details: { error: msg },
      }),
    };
  }
}
