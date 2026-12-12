import { type Clock, systemClock, logSwallowed } from "@cdas/core";
import {
  ReleaseCandidate,
  ReleaseCandidateSchema,
  DecisionReceipt,
  DecisionReceiptSchema,
  ReleaseVerificationResult,
  SignedDecisionPayload,
  isZeroDigest,
} from "./schemas.js";
import { PolicyManager } from "./allowlist.js";
import { DecisionRegistry } from "./registry.js";
import {
  verifyDecisionPayloadSignature,
  computeSignedPayloadDigest,
} from "./crypto.js";
import { designReceiptRegistry as defaultDesignReceiptRegistry, DesignReceiptRegistry } from "@cdas/design";

export interface VerifyReleaseOptions {
  currentTime?: string;
  allowClockSkewSeconds?: number;
  clock?: Clock;
  designReceiptRegistry?: DesignReceiptRegistry;
}

/**
 * Central Release Authorization Verifier.
 * Deterministically checks all cryptographic bindings, allowlist enrollment,
 * anti-replay, and source/artifact freshness.
 */
export function verifyReleaseAuthorization(
  candidateInput: ReleaseCandidate,
  receiptInput: DecisionReceipt,
  policyManager: PolicyManager,
  registry: DecisionRegistry,
  options?: VerifyReleaseOptions
): ReleaseVerificationResult {
  const verifiedAt = options?.currentTime ?? (options?.clock ?? systemClock).nowIso();

  // 1. Strict schema parse
  const candidateParsed = ReleaseCandidateSchema.safeParse(candidateInput);
  if (!candidateParsed.success) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "RECEIPT_INVALID",
      reason: `Invalid candidate contract: ${candidateParsed.error.message}`,
      candidate_id: (candidateInput as { candidate_id?: string })?.candidate_id ?? "UNKNOWN",
      receipt_id: (receiptInput as { receipt_id?: string })?.receipt_id ?? null,
      verified_at: verifiedAt,
      details: {},
    };
  }
  const candidate = candidateParsed.data;

  const receiptParsed = DecisionReceiptSchema.safeParse(receiptInput);
  if (!receiptParsed.success) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "RECEIPT_INVALID",
      reason: `Invalid receipt schema: ${receiptParsed.error.message}`,
      candidate_id: candidate.candidate_id,
      receipt_id: (receiptInput as { receipt_id?: string })?.receipt_id ?? null,
      verified_at: verifiedAt,
      details: {},
    };
  }
  const receipt = receiptParsed.data;

  // 2. Receipt status check
  if (receipt.lifecycle.status === "REVOKED") {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "RECEIPT_REVOKED",
      reason: `Decision receipt '${receipt.receipt_id}' has been revoked by security administrator`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: { status: receipt.lifecycle.status },
    };
  }

  // 3. Expiration and monotonic clock integrity with bounded skew tolerance
  const policy = policyManager.getPolicy();
  const skewToleranceMs =
    (options?.allowClockSkewSeconds ?? policy.clock_skew_tolerance_seconds) * 1000;
  const receiptExpiresTime = Date.parse(receipt.expires_at);
  const receiptCreatedTime = Date.parse(receipt.created_at);
  const verifyTime = Date.parse(verifiedAt);

  if (Number.isNaN(receiptExpiresTime) || Number.isNaN(receiptCreatedTime) || Number.isNaN(verifyTime)) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "INVALID_TIMESTAMP",
      reason: `Malformed timestamp detected in receipt or verification environment (expires_at: '${receipt.expires_at}', created_at: '${receipt.created_at}', verified_at: '${verifiedAt}')`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: { expires_at: receipt.expires_at, created_at: receipt.created_at, verified_at: verifiedAt },
    };
  }

  // Detect backward clock rollback across restarts
  if (verifyTime < receiptCreatedTime - skewToleranceMs) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "TIME_ANOMALY",
      reason: `Backward clock rollback anomaly detected: verification time (${verifiedAt}) precedes receipt creation time (${receipt.created_at}) beyond skew tolerance (${skewToleranceMs}ms)`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {
        receipt_created_at: receipt.created_at,
        verified_at: verifiedAt,
        skew_tolerance_ms: skewToleranceMs,
      },
    };
  }

  if (verifyTime - receiptExpiresTime > skewToleranceMs) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "RECEIPT_EXPIRED",
      reason: `Receipt expired at ${receipt.expires_at} (verified at ${verifiedAt})`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: { expires_at: receipt.expires_at, verified_at: verifiedAt },
    };
  }

  // 4. Zero digest rejection
  if (
    isZeroDigest(candidate.source_snapshot_digest) ||
    isZeroDigest(candidate.manifest_digest) ||
    isZeroDigest(candidate.config_digest) ||
    isZeroDigest(candidate.stage13_receipt_digest) ||
    isZeroDigest(candidate.artifact_digest) ||
    isZeroDigest(receipt.candidate.source_snapshot_digest) ||
    isZeroDigest(receipt.candidate.manifest_digest) ||
    isZeroDigest(receipt.candidate.config_digest) ||
    isZeroDigest(receipt.candidate.stage13_receipt_digest) ||
    isZeroDigest(receipt.candidate.artifact_digest)
  ) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "ZERO_DIGEST_FORBIDDEN",
      reason: "Zero-filled placeholder digest detected in release candidate",
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {},
    };
  }

  // 5. Candidate source, config & artifact identity match
  if (receipt.candidate.candidate_id !== candidate.candidate_id) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "SOURCE_MISMATCH",
      reason: `Receipt candidate ID '${receipt.candidate.candidate_id}' does not match live candidate '${candidate.candidate_id}'`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {},
    };
  }

  if (receipt.candidate.source_snapshot_digest !== candidate.source_snapshot_digest) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "SOURCE_MISMATCH",
      reason: `Source snapshot mutation detected: live digest '${candidate.source_snapshot_digest}' != signed digest '${receipt.candidate.source_snapshot_digest}'`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {
        live_source_digest: candidate.source_snapshot_digest,
        signed_source_digest: receipt.candidate.source_snapshot_digest,
      },
    };
  }

  if (receipt.candidate.config_digest !== candidate.config_digest) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "CONFIG_MISMATCH",
      reason: `Config digest mismatch: live config digest '${candidate.config_digest}' != signed config digest '${receipt.candidate.config_digest}'`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {
        live_config_digest: candidate.config_digest,
        signed_config_digest: receipt.candidate.config_digest,
      },
    };
  }

  if (receipt.candidate.artifact_digest !== candidate.artifact_digest) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "ARTIFACT_MISMATCH",
      reason: `Artifact substitution detected: live artifact digest '${candidate.artifact_digest}' != signed artifact digest '${receipt.candidate.artifact_digest}'`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {
        live_artifact_digest: candidate.artifact_digest,
        signed_artifact_digest: receipt.candidate.artifact_digest,
      },
    };
  }

  if (
    receipt.candidate.stage13_receipt_id !== candidate.stage13_receipt_id ||
    receipt.candidate.stage13_receipt_digest !== candidate.stage13_receipt_digest
  ) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "STAGE13_RECEIPT_MISMATCH",
      reason: `Stage 13 receipt mismatch: candidate '${candidate.stage13_receipt_id}' (${candidate.stage13_receipt_digest}) != receipt '${receipt.candidate.stage13_receipt_id}' (${receipt.candidate.stage13_receipt_digest})`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {},
    };
  }

  if (receipt.candidate.target_environment !== candidate.target_environment) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "POLICY_MISMATCH",
      reason: `Target environment mismatch: receipt authorizes '${receipt.candidate.target_environment}' but candidate target is '${candidate.target_environment}'`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {},
    };
  }

  // 6. Stage 13 Provenance and Revocation verification
  const dRegistry = options?.designReceiptRegistry ?? defaultDesignReceiptRegistry;
  if (dRegistry) {
    const s13Val = dRegistry.validateReceipt(candidate.stage13_receipt_id);
    if (!s13Val.ok) {
      if (s13Val.code === "REVOKED_EVIDENCE_RECEIPT") {
        return {
          schema: "cdas.release_verification.v1",
          authorized: false,
          code: "STAGE13_RECEIPT_REVOKED",
          reason: `Stage 13 evidence receipt '${candidate.stage13_receipt_id}' is revoked: ${s13Val.reason ?? "unspecified"}`,
          candidate_id: candidate.candidate_id,
          receipt_id: receipt.receipt_id,
          verified_at: verifiedAt,
          details: { stage13_receipt_id: candidate.stage13_receipt_id },
        };
      }
      return {
        schema: "cdas.release_verification.v1",
        authorized: false,
        code: "RECEIPT_INVALID",
        reason: `Stage 13 evidence receipt '${candidate.stage13_receipt_id}' validation failed: ${s13Val.reason ?? "unknown"}`,
        candidate_id: candidate.candidate_id,
        receipt_id: receipt.receipt_id,
        verified_at: verifiedAt,
        details: { stage13_receipt_id: candidate.stage13_receipt_id },
      };
    }

    if (s13Val.record?.receipt?.hard_gates) {
      const hardGates = s13Val.record.receipt.hard_gates;
      const anyFailed = hardGates.results.some((r) => r.status === "FAIL");
      if (receipt.evaluation_summary.hard_gate_pass && anyFailed) {
        return {
          schema: "cdas.release_verification.v1",
          authorized: false,
          code: "CONTRADICTORY_GATE_RESULTS",
          reason: "Stage 13 evaluation contains failing hard gates but receipt claims hard gates passed",
          candidate_id: candidate.candidate_id,
          receipt_id: receipt.receipt_id,
          verified_at: verifiedAt,
          details: {},
        };
      }
    }
  }

  // 5. Policy version and digest match
  const currentPolicyDigest = policyManager.getPolicyDigest();
  if (receipt.evaluation_summary.policy_digest !== currentPolicyDigest) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "POLICY_MISMATCH",
      reason: `Release policy has changed: signed policy digest '${receipt.evaluation_summary.policy_digest}' != active policy digest '${currentPolicyDigest}'`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {
        signed_policy_digest: receipt.evaluation_summary.policy_digest,
        current_policy_digest: currentPolicyDigest,
      },
    };
  }

  // 6. Enrolled Key verification
  let enrolledKey;
  try {
    enrolledKey = policyManager.resolveEnrolledKey(
      receipt.decision.public_key_id,
      "RELEASE_OFFICER"
    );
  } catch (err) { logSwallowed("verifier.resolve_enrolled_key_failed", err);
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "UNENROLLED_KEY",
      reason: `Reviewer key resolution failed: ${err instanceof Error ? err.message : String(err)}`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: { key_id: receipt.decision.public_key_id },
    };
  }

  // 7. Nonce anti-replay verification
  if (!registry.isNonceConsumed(receipt.decision.nonce)) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "REPLAY_DETECTED",
      reason: `Decision nonce '${receipt.decision.nonce}' was not verified as consumed in trusted registry`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: { nonce: receipt.decision.nonce },
    };
  }

  // 8. Decision value check
  if (receipt.decision.value !== "AUTHORIZED") {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "POLICY_MISMATCH",
      reason: `Receipt records decision as '${receipt.decision.value}' (not AUTHORIZED)`,
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: { decision: receipt.decision.value, justification: receipt.decision.justification },
    };
  }

  // 9. Reconstruct or retrieve SignedDecisionPayload and verify Ed25519 signature
  const signedPayload: SignedDecisionPayload =
    receipt.decision.signed_payload ?? {
      schema: "cdas.signed_decision_payload.v1",
      decision_request: {
        schema: "cdas.decision_request.v1",
        challenge_id: receipt.decision.challenge_id,
        candidate_id: receipt.candidate.candidate_id,
        source_mode: receipt.candidate.source_mode,
        source_snapshot_digest: receipt.candidate.source_snapshot_digest,
        stage13_receipt_id: receipt.candidate.stage13_receipt_id,
        stage13_receipt_digest: receipt.candidate.stage13_receipt_digest,
        artifact_digest: receipt.candidate.artifact_digest,
        config_digest: receipt.candidate.config_digest,
        target_environment: receipt.candidate.target_environment,
        release_scope: receipt.candidate.release_scope,
        decision: receipt.decision.value,
        justification: receipt.decision.justification,
        waivers: [],
        waivers_digest: receipt.evaluation_summary.waivers_digest,
        policy_id: receipt.evaluation_summary.policy_id,
        policy_version: receipt.evaluation_summary.policy_version,
        policy_digest: receipt.evaluation_summary.policy_digest,
        reviewer_id: receipt.decision.reviewer_id,
        public_key_id: receipt.decision.public_key_id,
        nonce: receipt.decision.nonce,
        expires_at: receipt.expires_at,
      },
      review_display_hash: candidate.manifest_digest, // fallback display hash
      signed_at: receipt.created_at,
    };

  const computedDigest = computeSignedPayloadDigest(signedPayload);
  if (computedDigest !== receipt.decision.signed_payload_digest) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "SIGNATURE_INVALID",
      reason: "Signed payload digest mismatch: payload was altered after signing",
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: {
        computed_digest: computedDigest,
        receipt_digest: receipt.decision.signed_payload_digest,
      },
    };
  }

  const sigValid = verifyDecisionPayloadSignature(
    signedPayload,
    receipt.decision.signature_b64,
    enrolledKey.public_key_spki_der_b64
  );
  if (!sigValid) {
    return {
      schema: "cdas.release_verification.v1",
      authorized: false,
      code: "SIGNATURE_INVALID",
      reason: "Ed25519 signature verification failed against enrolled reviewer key",
      candidate_id: candidate.candidate_id,
      receipt_id: receipt.receipt_id,
      verified_at: verifiedAt,
      details: { key_id: enrolledKey.key_id },
    };
  }

  // All checks cleanly pass
  return {
    schema: "cdas.release_verification.v1",
    authorized: true,
    code: "AUTHORIZED",
    reason: "Candidate is cryptographically authorized for release by verified human review",
    candidate_id: candidate.candidate_id,
    receipt_id: receipt.receipt_id,
    verified_at: verifiedAt,
    details: {
      reviewer_id: receipt.decision.reviewer_id,
      public_key_id: receipt.decision.public_key_id,
      journal_seq: receipt.lifecycle.journal_seq,
    },
  };
}
