import { describe, it, expect } from "vitest";
import {
  generateEd25519KeyPair,
  signDecisionPayload,
  verifyDecisionPayloadSignature,
  computeSignedPayloadDigest,
  buildSigningBytes,
  generateChallengeNonce,
} from "../src/crypto.js";
import { SignedDecisionPayload, DOMAIN_SEPARATION_PREFIX } from "../src/schemas.js";

describe("Stage 14 Cryptographic Signing & Canonicalization", () => {
  const { publicKeySpkiDerB64, privateKeyPkcs8DerB64 } = generateEd25519KeyPair();

  const samplePayload: SignedDecisionPayload = {
    schema: "cdas.signed_decision_payload.v1",
    decision_request: {
      schema: "cdas.decision_request.v1",
      challenge_id: "CHAL-TEST",
      candidate_id: "CAND-TEST",
      source_mode: "GIT",
      source_snapshot_digest: "a".repeat(64),
      stage13_receipt_id: "REC-13-TEST",
      stage13_receipt_digest: "b".repeat(64),
      artifact_digest: "c".repeat(64),
      config_digest: "9".repeat(64),
      target_environment: "PRODUCTION",
      release_scope: "REPO",
      decision: "AUTHORIZED",
      justification: "All hard gates passed and Stage 13 verified",
      waivers: [],
      waivers_digest: "d".repeat(64),
      policy_id: "POL-001",
      policy_version: 1,
      policy_digest: "e".repeat(64),
      reviewer_id: "rev-01",
      public_key_id: "KEY-01",
      nonce: "f".repeat(64),
      expires_at: "2026-10-20T12:30:00.000Z",
    },
    review_display_hash: "1".repeat(64),
    signed_at: "2026-10-20T12:00:00.000Z",
  };

  it("builds domain-separated signing bytes with prefix", () => {
    const bytes = buildSigningBytes(samplePayload);
    expect(bytes.toString("utf8").startsWith(DOMAIN_SEPARATION_PREFIX)).toBe(true);
  });

  it("computes signed_payload_digest as SHA-256 of domain-separated bytes", () => {
    const digest = computeSignedPayloadDigest(samplePayload);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
  });

  it("signs and verifies decision payload successfully", () => {
    const { signatureB64, signedPayloadDigest } = signDecisionPayload(
      samplePayload,
      privateKeyPkcs8DerB64
    );

    expect(signatureB64.length).toBeGreaterThan(0);
    expect(signedPayloadDigest).toBe(computeSignedPayloadDigest(samplePayload));

    const valid = verifyDecisionPayloadSignature(
      samplePayload,
      signatureB64,
      publicKeySpkiDerB64
    );
    expect(valid).toBe(true);
  });

  it("rejects altered signed payload (fails cryptographic verification)", () => {
    const { signatureB64 } = signDecisionPayload(samplePayload, privateKeyPkcs8DerB64);

    // Tamper with decision from AUTHORIZED to REFUSED
    const tamperedPayload: SignedDecisionPayload = {
      ...samplePayload,
      decision_request: {
        ...samplePayload.decision_request,
        decision: "REFUSED",
      },
    };

    const valid = verifyDecisionPayloadSignature(
      tamperedPayload,
      signatureB64,
      publicKeySpkiDerB64
    );
    expect(valid).toBe(false);
  });

  it("rejects signature from a different key pair", () => {
    const keyPair2 = generateEd25519KeyPair();
    const { signatureB64 } = signDecisionPayload(samplePayload, keyPair2.privateKeyPkcs8DerB64);

    // Verify against first public key
    const valid = verifyDecisionPayloadSignature(
      samplePayload,
      signatureB64,
      publicKeySpkiDerB64
    );
    expect(valid).toBe(false);
  });

  it("generates 256-bit CSPRNG challenge nonces", () => {
    const nonce1 = generateChallengeNonce();
    const nonce2 = generateChallengeNonce();
    expect(nonce1).toHaveLength(64);
    expect(nonce2).toHaveLength(64);
    expect(nonce1).not.toBe(nonce2);
  });
});
