import { createHmac, createPrivateKey, createPublicKey, sign, verify, type JsonWebKey } from "node:crypto";
import { canonicalJson, sha256Hex, logSwallowed } from "@cdas/core";
import type { OfflineReasonCode } from "./vocab.js";
import type { OfflineKey } from "./config.js";

/**
 * Stage 9e Offline / Air-Gapped License Engine.
 * Implements compact 3-segment JWS token (Ed25519/EdDSA RFC 8037) encoding, canonical serialization,
 * strict schema validation, deterministic field tampering, machine binding, and rollback journal management.
 * Pure and deterministic: no wall-clock or external network dependencies.
 */

export interface OfflineLicenseHeader {
  alg: "EdDSA";
  crv: "Ed25519";
  typ: "CDAS-OFFLINE-LICENSE";
  kid: string;
  v: 1;
  [key: string]: unknown;
}

export interface OfflineLicensePayload {
  license_id: string;
  schema_version: 1;
  subject: string;
  tenant_id?: string;
  issued_at: number;
  not_before: number;
  expires_at: number;
  machine_id: string;
  features: string[];
  watermark_seq?: number;
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface RollbackJournalState {
  schema: "cdas.rollback_journal.v1";
  node_id: string;
  last_verified_at: number;
  high_watermark_seq: number;
  last_license_id: string;
  journal_hmac: string;
}

export interface MachineAttributes {
  cpu_model: string;
  primary_mac: string;
  system_uuid: string;
}

export interface OfflineVerificationInput {
  token: string;
  trusted_keys: OfflineKey[];
  revoked_license_ids?: string[] | undefined;
  current_time: number;
  machine_attributes?: MachineAttributes | null | undefined;
  journal_state?: RollbackJournalState | null | undefined;
  hmac_secret?: string | undefined;
}

export interface OfflineVerificationResult {
  status: "PASS" | "FAIL";
  reason_code: OfflineReasonCode;
  license_id?: string;
  details: string;
  partial_rollback_protection?: boolean;
  updated_journal?: RollbackJournalState | null;
}

/** Encode Buffer to URL-safe base64 without padding. */
export const b64urlEncode = (buf: Buffer): string => buf.toString("base64url");

/** Decode URL-safe base64 string to Buffer. */
export const b64urlDecode = (str: string): Buffer => Buffer.from(str, "base64url");

/** Derive deterministic canonical SHA-256 machine_id from hardware attributes. */
export function deriveMachineId(attrs: MachineAttributes): string {
  const norm = {
    cpu_model: attrs.cpu_model.trim().toLowerCase(),
    primary_mac: attrs.primary_mac.trim().toLowerCase(),
    system_uuid: attrs.system_uuid.trim().toLowerCase(),
  };
  return sha256Hex(canonicalJson(norm));
}

/** Deterministic signing input: base64url(canonicalJson(header)) + "." + base64url(canonicalJson(payload)) */
export function createSigningInput(header: Record<string, unknown>, payload: Record<string, unknown>): string {
  const hEnc = b64urlEncode(Buffer.from(canonicalJson(header), "utf8"));
  const pEnc = b64urlEncode(Buffer.from(canonicalJson(payload), "utf8"));
  return `${hEnc}.${pEnc}`;
}

/** Sign payload using Ed25519 private JWK. Returns compact 3-segment token. */
export function signOfflineLicense(
  header: OfflineLicenseHeader,
  payload: OfflineLicensePayload,
  privateJwk: JsonWebKey
): string {
  const signingInput = createSigningInput(header as unknown as Record<string, unknown>, payload as unknown as Record<string, unknown>);
  const privKey = createPrivateKey({ key: privateJwk, format: "jwk" });
  const sig = sign(null, Buffer.from(signingInput, "utf8"), privKey);
  return `${signingInput}.${b64urlEncode(sig)}`;
}

/** Compute state HMAC over canonical journal data using SHA-256. */
export function computeJournalHmac(
  data: { schema: string; node_id: string; last_verified_at: number; high_watermark_seq: number; last_license_id: string },
  secret: string
): string {
  if (!secret) throw new Error("HMAC_SECRET_MISSING: journal secret is required");
  return createHmac("sha256", secret).update(canonicalJson(data)).digest("hex");
}

/** Parse and validate rollback journal, detecting corrupt state or first-run absence. */
export function evaluateJournal(
  state: RollbackJournalState | null | undefined,
  secret: string
): { valid: boolean; corrupt: boolean; state: RollbackJournalState | null } {
  if (state === null || state === undefined) {
    return { valid: false, corrupt: false, state: null };
  }
  if (
    typeof state !== "object" ||
    state.schema !== "cdas.rollback_journal.v1" ||
    typeof state.node_id !== "string" ||
    typeof state.last_verified_at !== "number" ||
    typeof state.high_watermark_seq !== "number" ||
    typeof state.last_license_id !== "string" ||
    typeof state.journal_hmac !== "string"
  ) {
    return { valid: false, corrupt: true, state: null };
  }
  try {
    const check = {
      schema: state.schema,
      node_id: state.node_id,
      last_verified_at: state.last_verified_at,
      high_watermark_seq: state.high_watermark_seq,
      last_license_id: state.last_license_id,
    };
    const expected = computeJournalHmac(check, secret);
    if (expected !== state.journal_hmac) {
      return { valid: false, corrupt: true, state: null };
    }
    return { valid: true, corrupt: false, state };
  } catch (e) { logSwallowed("offlinelicense.evaluate_journal_failed", e);
    return { valid: false, corrupt: true, state: null };
  }
}

/**
 * Pure and deterministic offline license verifier.
 * Strictly verifies Ed25519 signatures, timestamps, machine binding, revocation, and rollback invariants.
 * Zero network dependencies. Never fails silently.
 */
export function verifyOfflineLicense(input: OfflineVerificationInput): OfflineVerificationResult {
  const { token, trusted_keys, revoked_license_ids = [], current_time, machine_attributes, journal_state, hmac_secret } = input;

  // 1. Structural segment validation
  const segments = token.split(".");
  if (segments.length !== 3) {
    return { status: "FAIL", reason_code: "MALFORMED_FORMAT", details: `Token must have exactly 3 segments, found ${segments.length}` };
  }
  const [hStr, pStr, sStr] = segments as [string, string, string];
  if (!hStr || !pStr || !sStr) {
    return { status: "FAIL", reason_code: "MALFORMED_FORMAT", details: "One or more token segments are empty" };
  }

  // Base64url regex validation
  const b64urlRegex = /^[A-Za-z0-9_-]+$/;
  if (!b64urlRegex.test(hStr) || !b64urlRegex.test(pStr) || !b64urlRegex.test(sStr)) {
    return { status: "FAIL", reason_code: "MALFORMED_FORMAT", details: "Token contains invalid base64url characters" };
  }

  // 2. Header parsing & strict checks
  let headerObj: Record<string, unknown>;
  try {
    const rawH = b64urlDecode(hStr).toString("utf8");
    const parsedH = JSON.parse(rawH) as unknown;
    if (parsedH === null || typeof parsedH !== "object" || Array.isArray(parsedH)) {
      return { status: "FAIL", reason_code: "MALFORMED_FORMAT", details: "Header must be a non-null, non-array JSON object" };
    }
    headerObj = parsedH as Record<string, unknown>;
  } catch (e) { logSwallowed("offlinelicense.verify_offline_license_failed", e, {}, "INFO");
    return { status: "FAIL", reason_code: "MALFORMED_FORMAT", details: "Header is not valid JSON" };
  }

  // Strict header field check: no unknown fields allowed
  const allowedHeaderKeys = new Set(["alg", "crv", "typ", "kid", "v"]);
  for (const k of Object.keys(headerObj)) {
    if (!allowedHeaderKeys.has(k)) {
      return { status: "FAIL", reason_code: "UNSUPPORTED_ALG", details: `Unknown or disallowed header field: '${k}'` };
    }
  }

  if (headerObj.alg !== "EdDSA" || headerObj.crv !== "Ed25519") {
    return { status: "FAIL", reason_code: "UNSUPPORTED_ALG", details: `Disallowed algorithm/curve: alg=${String(headerObj.alg)}, crv=${String(headerObj.crv)}` };
  }
  if (headerObj.typ !== "CDAS-OFFLINE-LICENSE" || headerObj.v !== 1) {
    return { status: "FAIL", reason_code: "UNSUPPORTED_ALG", details: `Disallowed header typ/v: typ=${String(headerObj.typ)}, v=${String(headerObj.v)}` };
  }
  if (typeof headerObj.kid !== "string" || !headerObj.kid.trim()) {
    return { status: "FAIL", reason_code: "UNTRUSTED_KEY", details: "Header missing valid kid" };
  }
  const kid = headerObj.kid;

  // 3. Trusted key resolution and validity window enforcement
  const matchedKey = trusted_keys.find((k) => k.kid === kid);
  if (!matchedKey) {
    return { status: "FAIL", reason_code: "UNTRUSTED_KEY", details: `Key ID '${kid}' is not recognized in trusted keys catalog` };
  }
  if (matchedKey.status === "REVOKED") {
    return { status: "FAIL", reason_code: "SIGNING_KEY_REVOKED", details: `Key ID '${kid}' has been revoked` };
  }
  if (matchedKey.valid_from !== undefined && current_time < matchedKey.valid_from) {
    return { status: "FAIL", reason_code: "KEY_NOT_YET_VALID", details: `Key ID '${kid}' is not yet valid (valid_from ${matchedKey.valid_from}, current ${current_time})` };
  }
  if (matchedKey.valid_until !== undefined && current_time > matchedKey.valid_until && matchedKey.status !== "RETIRED") {
    return { status: "FAIL", reason_code: "KEY_EXPIRED", details: `Key ID '${kid}' expired at ${matchedKey.valid_until} (current ${current_time})` };
  }

  // 4. Ed25519 Signature Verification
  const signingInput = `${hStr}.${pStr}`;
  let sigBuf: Buffer;
  try {
    sigBuf = b64urlDecode(sStr);
  } catch (e) { logSwallowed("offlinelicense.verify_offline_license_failed_2", e);
    return { status: "FAIL", reason_code: "INVALID_SIGNATURE", details: "Signature decode failed" };
  }

  let verified = false;
  try {
    const pubKey = createPublicKey({ key: matchedKey.public_jwk as JsonWebKey, format: "jwk" });
    verified = verify(null, Buffer.from(signingInput, "utf8"), pubKey, sigBuf);
  } catch (e) { logSwallowed("offlinelicense.verify_offline_license_failed_3", e);
    verified = false;
  }

  if (!verified) {
    return { status: "FAIL", reason_code: "INVALID_SIGNATURE", details: "Ed25519 cryptographic signature verification failed" };
  }

  // 5. Payload parsing & strict schema verification
  let payloadObj: Record<string, unknown>;
  try {
    const rawP = b64urlDecode(pStr).toString("utf8");
    const parsed = JSON.parse(rawP) as unknown;
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", details: "Payload must be a non-null JSON object" };
    }
    payloadObj = parsed as Record<string, unknown>;
  } catch (e) { logSwallowed("offlinelicense.verify_offline_license_failed_4", e, {}, "INFO");
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", details: "Payload is not valid JSON" };
  }

  // Strict payload fields check: no unknown fields allowed at root
  const allowedPayloadKeys = new Set([
    "license_id", "schema_version", "subject", "tenant_id",
    "issued_at", "not_before", "expires_at", "machine_id",
    "features", "watermark_seq", "metadata",
  ]);
  for (const k of Object.keys(payloadObj)) {
    if (!allowedPayloadKeys.has(k)) {
      return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", details: `Disallowed unknown payload field: '${k}'` };
    }
  }

  // Validate required field types and numeric bounds
  if (typeof payloadObj.license_id !== "string" || !payloadObj.license_id.trim()) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", details: "license_id must be a non-empty string" };
  }
  const license_id = payloadObj.license_id;

  if (payloadObj.schema_version !== 1) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: `Unsupported schema_version: ${String(payloadObj.schema_version)} (expected 1)` };
  }

  if (typeof payloadObj.subject !== "string" || !payloadObj.subject.trim()) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "subject must be a non-empty string" };
  }

  if (payloadObj.tenant_id !== undefined && (typeof payloadObj.tenant_id !== "string" || !payloadObj.tenant_id.trim())) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "tenant_id must be a non-empty string if provided" };
  }

  if (typeof payloadObj.machine_id !== "string" || !payloadObj.machine_id.trim()) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "machine_id must be a non-empty string" };
  }
  const machine_id = payloadObj.machine_id;

  if (!Array.isArray(payloadObj.features) || !payloadObj.features.every((f) => typeof f === "string" && f.trim().length > 0)) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "features must be an array of non-empty strings" };
  }

  if (payloadObj.watermark_seq !== undefined) {
    if (typeof payloadObj.watermark_seq !== "number" || !Number.isInteger(payloadObj.watermark_seq) || payloadObj.watermark_seq < 0) {
      return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "watermark_seq must be a non-negative integer" };
    }
  }

  if (payloadObj.metadata !== undefined) {
    if (payloadObj.metadata === null || typeof payloadObj.metadata !== "object" || Array.isArray(payloadObj.metadata)) {
      return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "metadata must be a JSON object" };
    }
  }

  // Check revocation list
  if (revoked_license_ids.includes(license_id)) {
    return { status: "FAIL", reason_code: "LICENSE_REVOKED", license_id, details: `License ID '${license_id}' is revoked in offline manifest` };
  }

  // Key retirement check: fresh license issued after key retirement date
  const issued_at = typeof payloadObj.issued_at === "number" && Number.isFinite(payloadObj.issued_at) ? payloadObj.issued_at : NaN;
  if (Number.isNaN(issued_at) || issued_at < 0) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "Missing or invalid issued_at timestamp" };
  }

  if (matchedKey.status === "RETIRED" && matchedKey.valid_until !== undefined && issued_at > matchedKey.valid_until) {
    return { status: "FAIL", reason_code: "RETIRED_KEY_USED", license_id, details: `License was issued using retired key '${kid}' after retirement boundary` };
  }

  // Temporal validation
  const not_before = typeof payloadObj.not_before === "number" && Number.isFinite(payloadObj.not_before) ? payloadObj.not_before : NaN;
  const expires_at = typeof payloadObj.expires_at === "number" && Number.isFinite(payloadObj.expires_at) ? payloadObj.expires_at : NaN;
  if (Number.isNaN(not_before) || Number.isNaN(expires_at) || not_before < 0 || expires_at < not_before) {
    return { status: "FAIL", reason_code: "TAMPERED_PAYLOAD", license_id, details: "Missing or invalid temporal bounds (expires_at must be >= not_before)" };
  }

  // Pre-issuance clock skew check (stateless)
  if (current_time < issued_at) {
    return { status: "FAIL", reason_code: "CLOCK_SKEW_PRE_ISSUANCE", license_id, details: `System time (${current_time}) is earlier than license issuance time (${issued_at})` };
  }

  // Expiration and not-before checks
  if (current_time < not_before) {
    return { status: "FAIL", reason_code: "LICENSE_NOT_YET_VALID", license_id, details: `License is not yet valid (valid from ${not_before}, current ${current_time})` };
  }
  if (current_time > expires_at) {
    return { status: "FAIL", reason_code: "LICENSE_EXPIRED", license_id, details: `License expired at ${expires_at} (current ${current_time})` };
  }

  // 6. Machine binding verification
  if (!machine_attributes || !machine_attributes.cpu_model || !machine_attributes.primary_mac || !machine_attributes.system_uuid) {
    return { status: "FAIL", reason_code: "FINGERPRINT_COLLECTION_FAILED", license_id, details: "License requires machine binding, but host hardware attributes are unavailable" };
  }
  const hostMachineId = deriveMachineId(machine_attributes);
  if (hostMachineId !== machine_id) {
    return { status: "FAIL", reason_code: "MACHINE_BINDING_MISMATCH", license_id, details: `Hardware fingerprint mismatch: license expects '${machine_id}', host is '${hostMachineId}'` };
  }

  // 7. Rollback Journal & Watermark Verification
  let partialRollback = false;
  let updatedJournal: RollbackJournalState | null = null;
  const licenseSeq = typeof payloadObj.watermark_seq === "number" ? payloadObj.watermark_seq : 0;

  if (!journal_state) {
    partialRollback = true;
    if (hmac_secret) {
      const initialNodeId: string = machine_id;
      const initialData = {
        schema: "cdas.rollback_journal.v1" as const,
        node_id: initialNodeId,
        last_verified_at: current_time,
        high_watermark_seq: licenseSeq,
        last_license_id: license_id,
      };
      updatedJournal = {
        ...initialData,
        journal_hmac: computeJournalHmac(initialData, hmac_secret),
      };
    }
  } else {
    if (!hmac_secret) {
      return { status: "FAIL", reason_code: "HMAC_SECRET_MISSING", license_id, details: "Journal state provided but hmac_secret is missing to verify integrity" };
    }
    const journalEval = evaluateJournal(journal_state, hmac_secret);
    if (journalEval.corrupt) {
      return { status: "FAIL", reason_code: "ROLLBACK_STATE_CORRUPT", license_id, details: "Persistent rollback journal is corrupt or tampered" };
    }
    const currentJournal = journalEval.state!;

    // Monotonic clock rollback check
    if (current_time < currentJournal.last_verified_at) {
      return { status: "FAIL", reason_code: "CLOCK_ROLLBACK_DETECTED", license_id, details: `System time (${current_time}) is earlier than last recorded verification timestamp (${currentJournal.last_verified_at})` };
    }

    // Sequence replay check:
    // Repeated verification of the identical active license is permitted when time advances.
    // However, a distinct license presenting the same or lower sequence number is rejected as replay/collision.
    const rawSeq = payloadObj.watermark_seq;
    if (typeof rawSeq === "number") {
      if (rawSeq < currentJournal.high_watermark_seq) {
        return { status: "FAIL", reason_code: "STALE_LICENSE_SEQUENCE", license_id, details: `License sequence (${rawSeq}) is lower than high-water mark (${currentJournal.high_watermark_seq})` };
      }
      if (rawSeq === currentJournal.high_watermark_seq && license_id !== currentJournal.last_license_id) {
        return { status: "FAIL", reason_code: "STALE_LICENSE_SEQUENCE", license_id, details: `License sequence (${rawSeq}) has already been consumed by license '${currentJournal.last_license_id}'` };
      }
    }

    // Forward journal state
    const nextData = {
      schema: "cdas.rollback_journal.v1" as const,
      node_id: currentJournal.node_id,
      last_verified_at: Math.max(currentJournal.last_verified_at, current_time),
      high_watermark_seq: Math.max(currentJournal.high_watermark_seq, licenseSeq),
      last_license_id: license_id,
    };
    updatedJournal = {
      ...nextData,
      journal_hmac: computeJournalHmac(nextData, hmac_secret),
    };
  }

  return {
    status: "PASS",
    reason_code: "LICENSE_VERIFIED",
    license_id,
    details: "Offline license successfully verified against trusted Ed25519 key and local invariants",
    partial_rollback_protection: partialRollback,
    updated_journal: updatedJournal,
  };
}
