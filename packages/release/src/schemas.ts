import { z } from "zod";

export const Sha256 = z.string().regex(/^[0-9a-f]{64}$/, "must be a 64-char lowercase hex sha256 string");

export function isZeroDigest(d?: string | null): boolean {
  if (!d) return true;
  return /^[0]{64}$/.test(d);
}

export const DECISION_CHALLENGE_SCHEMA = "cdas.decision_challenge.v1" as const;
export const DECISION_REQUEST_SCHEMA = "cdas.decision_request.v1" as const;
export const SIGNED_DECISION_PAYLOAD_SCHEMA = "cdas.signed_decision_payload.v1" as const;
export const DECISION_RECEIPT_SCHEMA = "cdas.decision_receipt.v1" as const;
export const WAIVER_SCHEMA = "cdas.waiver.v1" as const;
export const RELEASE_POLICY_SCHEMA = "cdas.release_policy.v1" as const;
export const RELEASE_CANDIDATE_SCHEMA = "cdas.release_candidate.v1" as const;
export const RELEASE_VERIFICATION_SCHEMA = "cdas.release_verification.v1" as const;

export const DOMAIN_SEPARATION_PREFIX = "CDAS-STAGE14-DECISION-PAYLOAD-V1:\n" as const;

export const DECISION_VALUES = ["AUTHORIZED", "REFUSED"] as const;
export type DecisionValue = (typeof DECISION_VALUES)[number];

export const SOURCE_MODES = ["GIT", "LOCAL_SNAPSHOT"] as const;
export type SourceMode = (typeof SOURCE_MODES)[number];

export const ROLES = ["RELEASE_OFFICER", "SECURITY_ADMIN"] as const;
export type Role = (typeof ROLES)[number];

export const KEY_STATUSES = ["ACTIVE", "SUSPENDED", "REVOKED"] as const;
export type KeyStatus = (typeof KEY_STATUSES)[number];

export const AUTHORIZATION_STATES = [
  "BLOCKED_PENDING_STAGE_14",
  "REQUESTED",
  "PRECONDITIONS_VALIDATED",
  "AWAITING_HUMAN_DECISION",
  "DECISION_SIGNED",
  "DECISION_VERIFIED",
  "AUTHORIZED",
  "REFUSED",
  "INCONCLUSIVE",
  "EXPIRED",
  "REVOKED",
  "INVALIDATED",
  "REPLAY_REJECTED",
  "POLICY_REJECTED",
  "AUDIT_FAILURE",
  "RELEASE_EXECUTION_FAILED",
  "RELEASE_COMPLETED",
] as const;
export type AuthorizationState = (typeof AUTHORIZATION_STATES)[number];

export const NonceSchema = z
  .string()
  .regex(/^[0-9a-f]{64}$/, "nonce must be a 64-char lowercase hex string");

/* ---------- Waiver Schema ---------- */
export const WaiverSchema = z.object({
  schema: z.literal(WAIVER_SCHEMA),
  waiver_id: z.string().min(1),
  gate_id: z.string().min(1),
  candidate_id: z.string().min(1),
  source_snapshot_digest: Sha256,
  policy_version: z.number().int().positive(),
  justification: z.string().min(10, "waiver justification must be substantial"),
  compensating_controls: z.array(z.string().min(1)).min(1),
  requesting_identity: z.string().min(1),
  authorizing_role: z.literal("RELEASE_OFFICER"),
  expires_at: z.string().datetime(),
  created_at: z.string().datetime(),
});
export type Waiver = z.infer<typeof WaiverSchema>;

/* ---------- Release Candidate Identity ---------- */
export const ReleaseCandidateSchema = z.object({
  schema: z.literal(RELEASE_CANDIDATE_SCHEMA),
  candidate_id: z.string().min(1),
  codebase_id: z.string().min(1),
  source_mode: z.enum(SOURCE_MODES),
  source_snapshot_digest: Sha256,
  manifest_digest: Sha256,
  git_commit: z.string().regex(/^[0-9a-f]{40}$/).nullable(),
  config_digest: Sha256,
  stage13_receipt_id: z.string().min(1),
  stage13_receipt_digest: Sha256,
  artifact_digest: Sha256,
  target_environment: z.string().min(1),
  release_scope: z.string().min(1), // "REPO" or "COMPONENT:<path>"
  created_at: z.string().datetime(),
});
export type ReleaseCandidate = z.infer<typeof ReleaseCandidateSchema>;

/* ---------- Ephemeral Decision Challenge ---------- */
export const DecisionChallengeSchema = z.object({
  schema: z.literal(DECISION_CHALLENGE_SCHEMA),
  challenge_id: z.string().min(1),
  candidate_id: z.string().min(1),
  source_snapshot_digest: Sha256,
  stage13_receipt_id: z.string().min(1),
  stage13_receipt_digest: Sha256,
  artifact_digest: Sha256,
  config_digest: Sha256,
  policy_digest: Sha256,
  target_environment: z.string().min(1),
  nonce: NonceSchema,
  created_at: z.string().datetime(),
  expires_at: z.string().datetime(),
  review_display_hash: Sha256,
});
export type DecisionChallenge = z.infer<typeof DecisionChallengeSchema>;

/* ---------- Canonical Decision Request (Presented on Trusted Display) ---------- */
export const DecisionRequestSchema = z.object({
  schema: z.literal(DECISION_REQUEST_SCHEMA),
  challenge_id: z.string().min(1),
  candidate_id: z.string().min(1),
  source_mode: z.enum(SOURCE_MODES),
  source_snapshot_digest: Sha256,
  stage13_receipt_id: z.string().min(1),
  stage13_receipt_digest: Sha256,
  artifact_digest: Sha256,
  config_digest: Sha256,
  target_environment: z.string().min(1),
  release_scope: z.string().min(1),
  decision: z.enum(DECISION_VALUES),
  justification: z.string().min(5),
  waivers: z.array(WaiverSchema),
  waivers_digest: Sha256,
  policy_id: z.string().min(1),
  policy_version: z.number().int().positive(),
  policy_digest: Sha256,
  reviewer_id: z.string().min(1),
  public_key_id: z.string().min(1),
  nonce: NonceSchema,
  expires_at: z.string().datetime(),
});
export type DecisionRequest = z.infer<typeof DecisionRequestSchema>;

/* ---------- Signed Decision Payload (Signed by Reviewer Key) ---------- */
export const SignedDecisionPayloadSchema = z.object({
  schema: z.literal(SIGNED_DECISION_PAYLOAD_SCHEMA),
  decision_request: DecisionRequestSchema,
  review_display_hash: Sha256,
  signed_at: z.string().datetime(),
});
export type SignedDecisionPayload = z.infer<typeof SignedDecisionPayloadSchema>;

/* ---------- Decision Receipt (Registered Server Record) ---------- */
export const DecisionReceiptSchema = z.object({
  schema: z.literal(DECISION_RECEIPT_SCHEMA),
  receipt_id: z.string().min(1),
  created_at: z.string().datetime(),
  expires_at: z.string().datetime(),
  candidate: z.object({
    candidate_id: z.string().min(1),
    codebase_id: z.string().min(1),
    source_mode: z.enum(SOURCE_MODES),
    source_snapshot_digest: Sha256,
    manifest_digest: Sha256,
    git_commit: z.string().regex(/^[0-9a-f]{40}$/).nullable(),
    config_digest: Sha256,
    stage13_receipt_id: z.string().min(1),
    stage13_receipt_digest: Sha256,
    artifact_digest: Sha256,
    target_environment: z.string().min(1),
    release_scope: z.string().min(1),
  }),
  evaluation_summary: z.object({
    stage13_receipt_digest: Sha256,
    hard_gate_pass: z.boolean(),
    gates_evaluated: z.array(z.string()),
    waivers_applied: z.array(z.string()),
    waivers_digest: Sha256,
    policy_id: z.string().min(1),
    policy_version: z.number().int().positive(),
    policy_digest: Sha256,
  }),
  decision: z.object({
    value: z.enum(DECISION_VALUES),
    justification: z.string().min(5),
    reviewer_id: z.string().min(1),
    public_key_id: z.string().min(1),
    challenge_id: z.string().min(1),
    nonce: NonceSchema,
    signed_payload: SignedDecisionPayloadSchema.optional(),
    signed_payload_digest: Sha256,
    signature_b64: z.string().min(1),
  }),
  lifecycle: z.object({
    status: z.enum(["ACTIVE", "REVOKED", "EXPIRED", "SUPERSEDED"]),
    registered_at: z.string().datetime(),
    journal_seq: z.number().int().positive(),
    journal_entry_hash: Sha256,
  }),
});
export type DecisionReceipt = z.infer<typeof DecisionReceiptSchema>;

/* ---------- Allowlisted Credential in Policy ---------- */
export const EnrolledKeySchema = z.object({
  key_id: z.string().min(1),
  principal_id: z.string().min(1),
  role: z.enum(ROLES),
  algorithm: z.literal("Ed25519"),
  public_key_spki_der_b64: z.string().min(1),
  enrolled_at: z.string().datetime(),
  expires_at: z.string().datetime(),
  status: z.enum(KEY_STATUSES),
});
export type EnrolledKey = z.infer<typeof EnrolledKeySchema>;

/* ---------- Release Policy (.cdas/release-policy.json) ---------- */
export const ReleasePolicySchema = z.object({
  schema: z.literal(RELEASE_POLICY_SCHEMA),
  policy_id: z.string().min(1),
  version: z.number().int().positive(),
  prev_policy_digest: Sha256.nullable(),
  target_environments: z.array(z.string().min(1)).min(1),
  mandatory_hard_gates: z.array(z.string().min(1)).min(1),
  non_waivable_gates: z.array(z.string().min(1)).min(1),
  challenge_ttl_seconds: z.number().int().positive(),
  receipt_ttl_seconds: z.number().int().positive(),
  clock_skew_tolerance_seconds: z.number().int().nonnegative(),
  enrolled_keys: z.array(EnrolledKeySchema).min(1),
  admin_quorum_required: z.number().int().positive(),
});
export type ReleasePolicy = z.infer<typeof ReleasePolicySchema>;

/* ---------- Release Verification Result ---------- */
export const ReleaseVerificationCodeSchema = z.enum([
  "AUTHORIZED",
  "RECEIPT_INVALID",
  "SIGNATURE_INVALID",
  "UNENROLLED_KEY",
  "KEY_REVOKED",
  "RECEIPT_REVOKED",
  "RECEIPT_EXPIRED",
  "SOURCE_MISMATCH",
  "ARTIFACT_MISMATCH",
  "POLICY_MISMATCH",
  "REPLAY_DETECTED",
  "NON_WAIVABLE_VIOLATION",
  "STORAGE_ERROR",
  "TIME_ANOMALY",
  "INVALID_TIMESTAMP",
  "CANONICAL_DISPLAY_MISMATCH",
  "HUMAN_AUTHORIZATION_NOT_IMPLEMENTED",
  "CONFIG_MISMATCH",
  "STAGE13_RECEIPT_MISMATCH",
  "STAGE13_RECEIPT_REVOKED",
  "CONTRADICTORY_GATE_RESULTS",
  "ZERO_DIGEST_FORBIDDEN",
]);
export type ReleaseVerificationCode = z.infer<typeof ReleaseVerificationCodeSchema>;

/* ---------- Release Execution Lease ---------- */
export const RELEASE_EXECUTION_LEASE_SCHEMA = "cdas.release_execution_lease.v1" as const;
export const ReleaseExecutionLeaseSchema = z.object({
  schema: z.literal(RELEASE_EXECUTION_LEASE_SCHEMA),
  lease_id: z.string().min(1),
  candidate_id: z.string().min(1),
  receipt_id: z.string().min(1),
  verified_at: z.string().datetime(),
  issued_at: z.string().datetime(),
  expires_at: z.string().datetime(),
  artifact_digest: Sha256,
  hmac_signature: z.string().min(1),
});
export type ReleaseExecutionLease = z.infer<typeof ReleaseExecutionLeaseSchema>;

export const ReleaseVerificationResultSchema = z.object({
  schema: z.literal(RELEASE_VERIFICATION_SCHEMA),
  authorized: z.boolean(),
  code: ReleaseVerificationCodeSchema,
  reason: z.string(),
  candidate_id: z.string().min(1),
  receipt_id: z.string().nullable(),
  verified_at: z.string().datetime(),
  details: z.record(z.string(), z.unknown()),
});
export type ReleaseVerificationResult = z.infer<typeof ReleaseVerificationResultSchema>;
