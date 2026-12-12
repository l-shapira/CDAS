import { describe, it, expect } from "vitest";
import { sign } from "node:crypto";
import { canonicalJson } from "@cdas/core";
import {
  PolicyManager,
  PolicyAdminError,
  RELEASE_CAPABILITY_TOKEN,
  computePolicyDigest,
} from "../src/allowlist.js";
import { ReleasePolicy } from "../src/schemas.js";
import {
  generateEd25519KeyPair,
  importEd25519PrivateKey,
} from "../src/crypto.js";

describe("Stage 14 Trust Bootstrap, Allowlist & Separation of Duties", () => {
  const adminKey = generateEd25519KeyPair();
  const adminKey2 = generateEd25519KeyPair();
  const reviewerKey = generateEd25519KeyPair();

  const basePolicy: ReleasePolicy = {
    schema: "cdas.release_policy.v1",
    policy_id: "POL-ROOT",
    version: 1,
    prev_policy_digest: null,
    target_environments: ["PRODUCTION"],
    mandatory_hard_gates: ["ARCHITECTURE_CONSTRAINTS"],
    non_waivable_gates: ["ARCHITECTURE_CONSTRAINTS"],
    challenge_ttl_seconds: 900,
    receipt_ttl_seconds: 86400,
    clock_skew_tolerance_seconds: 30,
    enrolled_keys: [
      {
        key_id: "ADMIN-01",
        principal_id: "sec-admin",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "ADMIN-02",
        principal_id: "sec-admin-2",
        role: "SECURITY_ADMIN",
        algorithm: "Ed25519",
        public_key_spki_der_b64: adminKey2.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
      {
        key_id: "REV-01",
        principal_id: "lead-reviewer",
        role: "RELEASE_OFFICER",
        algorithm: "Ed25519",
        public_key_spki_der_b64: reviewerKey.publicKeySpkiDerB64,
        enrolled_at: "2026-10-01T00:00:00.000Z",
        expires_at: "2027-10-01T00:00:00.000Z",
        status: "ACTIVE",
      },
    ],
    admin_quorum_required: 2,
  };

  it("resolves active enrolled keys and enforces separation of duties", () => {
    const manager = new PolicyManager(basePolicy);

    // Can resolve reviewer as RELEASE_OFFICER
    const rev = manager.resolveEnrolledKey("REV-01", "RELEASE_OFFICER");
    expect(rev.principal_id).toBe("lead-reviewer");

    // Reviewer cannot act as SECURITY_ADMIN
    expect(() => manager.resolveEnrolledKey("REV-01", "SECURITY_ADMIN")).toThrow(
      PolicyAdminError
    );

    // Admin cannot act as RELEASE_OFFICER
    expect(() => manager.resolveEnrolledKey("ADMIN-01", "RELEASE_OFFICER")).toThrow(
      PolicyAdminError
    );
  });

  it("updates policy with valid administrator quorum signature and hash-chaining", () => {
    const manager = new PolicyManager(basePolicy);
    const initialDigest = manager.getPolicyDigest();

    const newPolicy: ReleasePolicy = {
      ...basePolicy,
      version: 2,
      prev_policy_digest: initialDigest,
      challenge_ttl_seconds: 600,
    };

    const updatePayloadBytes = Buffer.from(
      `CDAS-POLICY-UPDATE-V1:\n${canonicalJson(newPolicy)}`,
      "utf8"
    );
    const privKey1 = importEd25519PrivateKey(adminKey.privateKeyPkcs8DerB64);
    const sig1 = sign(null, updatePayloadBytes, privKey1).toString("base64");
    const privKey2 = importEd25519PrivateKey(adminKey2.privateKeyPkcs8DerB64);
    const sig2 = sign(null, updatePayloadBytes, privKey2).toString("base64");

    const newDigest = manager.updatePolicy(
      newPolicy,
      RELEASE_CAPABILITY_TOKEN,
      [
        { adminKeyId: "ADMIN-01", signatureB64: sig1 },
        { adminKeyId: "ADMIN-02", signatureB64: sig2 },
      ]
    );

    expect(newDigest).toBe(computePolicyDigest(newPolicy));
    expect(manager.getPolicy().version).toBe(2);
    expect(manager.getPolicy().challenge_ttl_seconds).toBe(600);
  });

  it("rejects policy rollback attempts (version <= current)", () => {
    const manager = new PolicyManager(basePolicy);
    const initialDigest = manager.getPolicyDigest();

    const rollbackPolicy: ReleasePolicy = {
      ...basePolicy,
      version: 1, // rollback attempt!
      prev_policy_digest: initialDigest,
    };

    expect(() =>
      manager.updatePolicy(rollbackPolicy, RELEASE_CAPABILITY_TOKEN, [
        { adminKeyId: "ADMIN-01", signatureB64: "dummy" },
      ])
    ).toThrow(PolicyAdminError);
  });

  it("revokes an active reviewer key by an administrator", () => {
    const manager = new PolicyManager(basePolicy);

    const payload = "CDAS-KEY-STATUS-UPDATE-V1:\nREV-01:REVOKED";
    const privKey = importEd25519PrivateKey(adminKey.privateKeyPkcs8DerB64);
    const sig = sign(null, Buffer.from(payload, "utf8"), privKey).toString("base64");

    manager.setKeyStatus(
      "REV-01",
      "REVOKED",
      RELEASE_CAPABILITY_TOKEN,
      "ADMIN-01",
      sig
    );

    // Resolving revoked key now throws PolicyAdminError
    expect(() => manager.resolveEnrolledKey("REV-01", "RELEASE_OFFICER")).toThrow(
      PolicyAdminError
    );
  });

  it("enforces dual-admin quorum for production policies and blocks quorum downgrades", () => {
    // Rejects production policy with single admin quorum
    expect(
      () =>
        new PolicyManager({
          ...basePolicy,
          admin_quorum_required: 1,
        })
    ).toThrow(/INSUFFICIENT_ADMIN_QUORUM/);

    // Rejects production policy where active admin count < quorum
    expect(
      () =>
        new PolicyManager({
          ...basePolicy,
          enrolled_keys: basePolicy.enrolled_keys.filter((k) => k.key_id !== "ADMIN-02"),
        })
    ).toThrow(/INSUFFICIENT_ADMIN_QUORUM/);

    // Rejects malformed enrolled key
    expect(
      () =>
        new PolicyManager({
          ...basePolicy,
          enrolled_keys: [
            ...basePolicy.enrolled_keys,
            {
              key_id: "MALFORMED-01",
              principal_id: "bad",
              role: "RELEASE_OFFICER",
              algorithm: "Ed25519",
              public_key_spki_der_b64: "not-a-valid-key",
              enrolled_at: "2026-10-01T00:00:00.000Z",
              expires_at: "2027-10-01T00:00:00.000Z",
              status: "ACTIVE",
            },
          ],
        })
    ).toThrow(/MALFORMED_ENROLLED_KEY/);
  });
});
