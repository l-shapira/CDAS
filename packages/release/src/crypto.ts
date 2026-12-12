import {
  generateKeyPairSync,
  createPublicKey,
  createPrivateKey,
  sign,
  verify,
  randomBytes,
  KeyObject,
} from "node:crypto";
import { canonicalJson, sha256Hex, logSwallowed } from "@cdas/core";
import {
  DOMAIN_SEPARATION_PREFIX,
  SignedDecisionPayload,
  SignedDecisionPayloadSchema,
} from "./schemas.js";

export interface KeyPairResult {
  publicKeySpkiDerB64: string;
  privateKeyPkcs8DerB64: string;
}

/**
 * Generates an RFC 8037 Ed25519 key pair with SPKI/PKCS#8 DER Base64 encodings.
 */
export function generateEd25519KeyPair(): KeyPairResult {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const privDer = privateKey.export({ type: "pkcs8", format: "der" }) as Buffer;
  return {
    publicKeySpkiDerB64: pubDer.toString("base64"),
    privateKeyPkcs8DerB64: privDer.toString("base64"),
  };
}

/**
 * Creates a Node KeyObject from an SPKI DER Base64 public key string.
 */
export function importEd25519PublicKey(spkiDerB64: string): KeyObject {
  const der = Buffer.from(spkiDerB64, "base64");
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

/**
 * Creates a Node KeyObject from a PKCS#8 DER Base64 private key string.
 */
export function importEd25519PrivateKey(pkcs8DerB64: string): KeyObject {
  const der = Buffer.from(pkcs8DerB64, "base64");
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

/**
 * Builds the exact domain-separated signing bytes for a signed decision payload.
 * SigningBytes = DOMAIN_SEPARATION_PREFIX + canonicalJson(parsedPayload)
 */
export function buildSigningBytes(payload: SignedDecisionPayload): Buffer {
  const parsed = SignedDecisionPayloadSchema.parse(payload);
  const canon = canonicalJson(parsed);
  return Buffer.concat([
    Buffer.from(DOMAIN_SEPARATION_PREFIX, "utf8"),
    Buffer.from(canon, "utf8"),
  ]);
}

/**
 * Computes the signed_payload_digest over the domain-separated signing bytes.
 * signed_payload_digest = SHA-256(SigningBytes)
 */
export function computeSignedPayloadDigest(payload: SignedDecisionPayload): string {
  const bytes = buildSigningBytes(payload);
  return sha256Hex(bytes);
}

/**
 * Signs a canonical decision payload using an Ed25519 private key.
 * Returns the Base64 signature and the signed_payload_digest.
 */
export function signDecisionPayload(
  payload: SignedDecisionPayload,
  privateKeyPkcs8DerB64: string
): { signatureB64: string; signedPayloadDigest: string } {
  const privKey = importEd25519PrivateKey(privateKeyPkcs8DerB64);
  const signingBytes = buildSigningBytes(payload);
  const sig = sign(null, signingBytes, privKey);
  const signedPayloadDigest = sha256Hex(signingBytes);
  return {
    signatureB64: sig.toString("base64"),
    signedPayloadDigest,
  };
}

/**
 * Verifies an Ed25519 signature against the domain-separated signing bytes.
 */
export function verifyDecisionPayloadSignature(
  payload: SignedDecisionPayload,
  signatureB64: string,
  publicKeySpkiDerB64: string
): boolean {
  try {
    const pubKey = importEd25519PublicKey(publicKeySpkiDerB64);
    const signingBytes = buildSigningBytes(payload);
    const sigBuffer = Buffer.from(signatureB64, "base64");
    if (sigBuffer.length !== 64) return false;
    return verify(null, signingBytes, pubKey, sigBuffer);
  } catch (e) { logSwallowed("crypto.verify_decision_payload_signature_failed", e);
    return false;
  }
}

/**
 * Generates a cryptographically secure 256-bit hex nonce.
 */
export function generateChallengeNonce(): string {
  return randomBytes(32).toString("hex");
}

/**
 * Computes the review display hash from arbitrary review summary fields.
 */
export function computeReviewDisplayHash(displayContext: Record<string, unknown>): string {
  return sha256Hex(canonicalJson(displayContext));
}
