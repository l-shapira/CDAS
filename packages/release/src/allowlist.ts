import { verify } from "node:crypto";
import { canonicalJson, sha256Hex, systemClock, type Clock } from "@cdas/core";
import {
  ReleasePolicy,
  ReleasePolicySchema,
  EnrolledKey,
  Role,
  KeyStatus,
} from "./schemas.js";
import { importEd25519PublicKey } from "./crypto.js";

export const RELEASE_CAPABILITY_TOKEN = Symbol("cdas.release.admin_capability");

export class PolicyAdminError extends Error {
  constructor(message: string) {
    super(`PolicyAdminError: ${message}`);
    this.name = "PolicyAdminError";
  }
}

/**
 * Validates a policy object, checks version monotonicity, and computes its canonical SHA-256 digest.
 */
export function computePolicyDigest(policy: ReleasePolicy): string {
  const parsed = ReleasePolicySchema.parse(policy);
  return sha256Hex(canonicalJson(parsed));
}

export function countDistinctActiveAdmins(keys: EnrolledKey[]): number {
  const activeAdmins = keys.filter(
    (k) => k.role === "SECURITY_ADMIN" && k.status === "ACTIVE"
  );
  const distinctPrincipals = new Set<string>();
  const distinctKeys = new Set<string>();
  const distinctPubKeys = new Set<string>();

  for (const k of activeAdmins) {
    distinctPrincipals.add(k.principal_id);
    distinctKeys.add(k.key_id);
    distinctPubKeys.add(k.public_key_spki_der_b64);
  }

  return Math.min(distinctPrincipals.size, distinctPubKeys.size, distinctKeys.size);
}

export class PolicyManager {
  private currentPolicy: ReleasePolicy;
  private policyHistoryDigests: string[] = [];
  private readonly clock: Clock;

  constructor(initialPolicy: ReleasePolicy, clock: Clock = systemClock) {
    this.currentPolicy = ReleasePolicySchema.parse(initialPolicy);
    this.clock = clock;

    // 1. Cryptographic validation of all enrolled public key encodings
    for (const key of this.currentPolicy.enrolled_keys) {
      try {
        importEd25519PublicKey(key.public_key_spki_der_b64);
      } catch (err) {
        throw new PolicyAdminError(
          `MALFORMED_ENROLLED_KEY: Key ID '${key.key_id}' has invalid Ed25519 public key encoding: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }

    // 2. Validate administrator quorum and separation of duties
    const distinctActiveAdmins = countDistinctActiveAdmins(this.currentPolicy.enrolled_keys);
    if (this.currentPolicy.admin_quorum_required < 1) {
      throw new PolicyAdminError("Policy admin_quorum_required must be >= 1");
    }
    if (distinctActiveAdmins < this.currentPolicy.admin_quorum_required) {
      throw new PolicyAdminError(
        `INSUFFICIENT_ADMIN_QUORUM: Policy requires quorum of ${this.currentPolicy.admin_quorum_required} administrators, but only ${distinctActiveAdmins} distinct active SECURITY_ADMIN identities are enrolled`
      );
    }
    if (
      this.currentPolicy.target_environments.includes("PRODUCTION") &&
      this.currentPolicy.admin_quorum_required < 2
    ) {
      throw new PolicyAdminError(
        `INSUFFICIENT_ADMIN_QUORUM: Production policy requires an administrator quorum of at least 2 (got ${this.currentPolicy.admin_quorum_required})`
      );
    }

    this.policyHistoryDigests.push(computePolicyDigest(this.currentPolicy));
  }

  getPolicy(): ReleasePolicy {
    return { ...this.currentPolicy };
  }

  getPolicyDigest(): string {
    return computePolicyDigest(this.currentPolicy);
  }

  /**
   * Looks up an enrolled key by key_id, verifying its active status and permitted role.
   */
  resolveEnrolledKey(keyId: string, requiredRole?: Role): EnrolledKey {
    const key = this.currentPolicy.enrolled_keys.find((k) => k.key_id === keyId);
    if (!key) {
      throw new PolicyAdminError(`Key ID '${keyId}' is not found in enrolled allowlist`);
    }
    if (key.status !== "ACTIVE") {
      throw new PolicyAdminError(`Key ID '${keyId}' is ${key.status}`);
    }
    const now = this.clock.nowIso();
    if (now > key.expires_at) {
      throw new PolicyAdminError(`Key ID '${keyId}' expired at ${key.expires_at}`);
    }
    if (requiredRole && key.role !== requiredRole) {
      throw new PolicyAdminError(
        `Key ID '${keyId}' has role '${key.role}', but role '${requiredRole}' is required`
      );
    }
    return { ...key };
  }

  /**
   * Updates policy requiring a valid capability token and verification of administrator signatures.
   * Enforces dual control / quorum when required.
   */
  updatePolicy(
    newPolicy: ReleasePolicy,
    capability: symbol,
    adminSignatures: Array<{ adminKeyId: string; signatureB64: string }>
  ): string {
    if (capability !== RELEASE_CAPABILITY_TOKEN) {
      throw new PolicyAdminError("Unauthorized policy modification: invalid capability token");
    }

    const parsed = ReleasePolicySchema.parse(newPolicy);

    // Monotonic version check
    if (parsed.version <= this.currentPolicy.version) {
      throw new PolicyAdminError(
        `Policy version rollback detected: new version ${parsed.version} <= current ${this.currentPolicy.version}`
      );
    }

    // Hash chaining check
    const currentDigest = this.getPolicyDigest();
    if (parsed.prev_policy_digest !== currentDigest) {
      throw new PolicyAdminError(
        `Policy chain broken: prev_policy_digest does not match current policy digest ${currentDigest}`
      );
    }

    // Quorum check
    const requiredQuorum = this.currentPolicy.admin_quorum_required;
    if (adminSignatures.length < requiredQuorum) {
      throw new PolicyAdminError(
        `Insufficient administrator quorum: got ${adminSignatures.length}, required ${requiredQuorum}`
      );
    }

    // Verify cryptographic validity and quorum in new policy
    for (const key of parsed.enrolled_keys) {
      try {
        importEd25519PublicKey(key.public_key_spki_der_b64);
      } catch (err) {
        throw new PolicyAdminError(
          `MALFORMED_ENROLLED_KEY: Key ID '${key.key_id}' in updated policy has invalid Ed25519 public key encoding: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }
    const distinctNewAdmins = countDistinctActiveAdmins(parsed.enrolled_keys);
    if (parsed.target_environments.includes("PRODUCTION") && parsed.admin_quorum_required < 2) {
      throw new PolicyAdminError(
        `QUORUM_DOWNGRADE_BLOCKED: Production policy requires an administrator quorum of at least 2 (got ${parsed.admin_quorum_required})`
      );
    }
    if (distinctNewAdmins < parsed.admin_quorum_required) {
      throw new PolicyAdminError(
        `INSUFFICIENT_ADMIN_QUORUM: Updated policy requires quorum of ${parsed.admin_quorum_required} administrators, but only ${distinctNewAdmins} distinct active SECURITY_ADMIN identities are enrolled`
      );
    }

    // Verify each administrator signature
    const distinctAdminKeys = new Set<string>();
    const distinctAdminPrincipals = new Set<string>();
    const updatePayloadBytes = Buffer.from(
      `CDAS-POLICY-UPDATE-V1:\n${canonicalJson(parsed)}`,
      "utf8"
    );

    for (const sig of adminSignatures) {
      if (distinctAdminKeys.has(sig.adminKeyId)) {
        throw new PolicyAdminError(`Duplicate admin key in quorum: ${sig.adminKeyId}`);
      }
      distinctAdminKeys.add(sig.adminKeyId);

      const adminKey = this.resolveEnrolledKey(sig.adminKeyId, "SECURITY_ADMIN");
      if (distinctAdminPrincipals.has(adminKey.principal_id)) {
        throw new PolicyAdminError(`Duplicate admin principal in quorum: ${adminKey.principal_id}`);
      }
      distinctAdminPrincipals.add(adminKey.principal_id);

      const pubKey = importEd25519PublicKey(adminKey.public_key_spki_der_b64);
      const sigBuf = Buffer.from(sig.signatureB64, "base64");

      const ok = verify(null, updatePayloadBytes, pubKey, sigBuf);
      if (!ok) {
        throw new PolicyAdminError(`Invalid signature from administrator key ${sig.adminKeyId}`);
      }
    }

    this.currentPolicy = parsed;
    const newDigest = computePolicyDigest(parsed);
    this.policyHistoryDigests.push(newDigest);
    return newDigest;
  }

  /**
   * Directly sets key status (e.g. REVOKED or SUSPENDED) by an authorized administrator.
   */
  setKeyStatus(
    keyId: string,
    status: KeyStatus,
    capability: symbol,
    adminKeyId: string,
    signatureB64: string
  ): void {
    if (capability !== RELEASE_CAPABILITY_TOKEN) {
      throw new PolicyAdminError("Unauthorized key revocation: invalid capability token");
    }
    const adminKey = this.resolveEnrolledKey(adminKeyId, "SECURITY_ADMIN");
    const targetKeyIndex = this.currentPolicy.enrolled_keys.findIndex((k) => k.key_id === keyId);
    if (targetKeyIndex === -1) {
      throw new PolicyAdminError(`Target key ID '${keyId}' not found`);
    }

    const payload = `CDAS-KEY-STATUS-UPDATE-V1:\n${keyId}:${status}`;
    const pubKey = importEd25519PublicKey(adminKey.public_key_spki_der_b64);
    const ok = verify(
      null,
      Buffer.from(payload, "utf8"),
      pubKey,
      Buffer.from(signatureB64, "base64")
    );
    if (!ok) {
      throw new PolicyAdminError(`Invalid signature from admin ${adminKeyId} for key revocation`);
    }

    const updatedKeys = [...this.currentPolicy.enrolled_keys];
    const target = updatedKeys[targetKeyIndex]!;
    updatedKeys[targetKeyIndex] = { ...target, status };

    if (target.role === "SECURITY_ADMIN" && target.status === "ACTIVE" && status !== "ACTIVE") {
      const remainingAdmins = countDistinctActiveAdmins(updatedKeys);
      if (remainingAdmins < this.currentPolicy.admin_quorum_required) {
        throw new PolicyAdminError(
          "INSUFFICIENT_ADMIN_QUORUM: Revocation would leave fewer active administrators than required quorum"
        );
      }
    }

    this.currentPolicy = {
      ...this.currentPolicy,
      version: this.currentPolicy.version + 1,
      prev_policy_digest: this.getPolicyDigest(),
      enrolled_keys: updatedKeys,
    };
    this.policyHistoryDigests.push(this.getPolicyDigest());
  }
}
