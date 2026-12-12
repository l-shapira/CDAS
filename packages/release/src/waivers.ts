import { canonicalJson, sha256Hex, type Clock, systemClock } from "@cdas/core";
import { Waiver, WaiverSchema, ReleasePolicy, ReleaseCandidate } from "./schemas.js";

export class WaiverValidationError extends Error {
  constructor(
    readonly code: string,
    message: string
  ) {
    super(`WaiverValidationError [${code}]: ${message}`);
    this.name = "WaiverValidationError";
  }
}

/**
 * Computes a deterministic canonical digest of an array of waivers.
 */
export function computeWaiversDigest(waivers: Waiver[]): string {
  const sorted = [...waivers].sort((a, b) =>
    a.waiver_id < b.waiver_id ? -1 : a.waiver_id > b.waiver_id ? 1 : 0
  );
  return sha256Hex(canonicalJson(sorted));
}

/**
 * Validates a waiver against the active release policy and target candidate.
 * Fails closed if:
 * 1. The target gate is defined as non-waivable in policy.
 * 2. Candidate ID or source snapshot digest does not match.
 * 3. Policy version does not match.
 * 4. Waiver has expired.
 * 5. Justification is missing or insufficient.
 * 6. Compensating controls are empty.
 */
export function validateWaiver(
  waiver: Waiver,
  policy: ReleasePolicy,
  candidate: ReleaseCandidate,
  clock: Clock = systemClock
): void {
  const parsed = WaiverSchema.parse(waiver);

  // 1. Check non-waivable gates
  if (policy.non_waivable_gates.includes(parsed.gate_id)) {
    throw new WaiverValidationError(
      "NON_WAIVABLE_GATE_VIOLATION",
      `Gate '${parsed.gate_id}' is designated non-waivable in release policy ${policy.policy_id} v${policy.version}`
    );
  }

  // 2. Candidate and source digest binding
  if (parsed.candidate_id !== candidate.candidate_id) {
    throw new WaiverValidationError(
      "WAIVER_CANDIDATE_MISMATCH",
      `Waiver candidate '${parsed.candidate_id}' does not match target candidate '${candidate.candidate_id}'`
    );
  }
  if (parsed.source_snapshot_digest !== candidate.source_snapshot_digest) {
    throw new WaiverValidationError(
      "WAIVER_SOURCE_MISMATCH",
      `Waiver source digest '${parsed.source_snapshot_digest}' does not match candidate source digest '${candidate.source_snapshot_digest}'`
    );
  }

  // 3. Policy version binding
  if (parsed.policy_version !== policy.version) {
    throw new WaiverValidationError(
      "WAIVER_POLICY_VERSION_MISMATCH",
      `Waiver policy version ${parsed.policy_version} does not match active policy version ${policy.version}`
    );
  }

  // 4. Expiration
  const now = clock.nowIso();
  if (now > parsed.expires_at) {
    throw new WaiverValidationError(
      "WAIVER_EXPIRED",
      `Waiver '${parsed.waiver_id}' expired at ${parsed.expires_at} (current time: ${now})`
    );
  }

  // 5. Compensating controls
  if (parsed.compensating_controls.length === 0) {
    throw new WaiverValidationError(
      "MISSING_COMPENSATING_CONTROLS",
      `Waiver '${parsed.waiver_id}' must specify at least one valid compensating control`
    );
  }
}

/**
 * Validates a set of waivers against a candidate and policy.
 */
export function validateWaivers(
  waivers: Waiver[],
  policy: ReleasePolicy,
  candidate: ReleaseCandidate
): string {
  for (const w of waivers) {
    validateWaiver(w, policy, candidate);
  }
  return computeWaiversDigest(waivers);
}
