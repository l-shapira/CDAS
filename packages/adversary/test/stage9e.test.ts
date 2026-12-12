import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import {
  deriveMachineId,
  signOfflineLicense,
  verifyOfflineLicense,
  computeJournalHmac,
  type OfflineLicenseHeader,
  type OfflineLicensePayload,
  type MachineAttributes,
  type RollbackJournalState,
} from "../src/offlineLicense.js";
import { TOKEN_FOREIGN_ED25519_JWK } from "../src/vocab.js";
import type { OfflineKey } from "../src/config.js";

describe("Stage 9e Offline / Air-Gapped License Verification", () => {
  // Generate a legitimate trusted Ed25519 keypair for tests
  const trustedPair = generateKeyPairSync("ed25519");
  const trustedPubJwk = trustedPair.publicKey.export({ format: "jwk" }) as { crv: "Ed25519"; x: string; kty: "OKP" };
  const trustedPrivJwk = trustedPair.privateKey.export({ format: "jwk" });

  const trustedKey: OfflineKey = {
    kid: "ed25519_test_trusted_01",
    crv: "Ed25519",
    public_jwk: trustedPubJwk,
    status: "ACTIVE",
    valid_from: 1700000000,
    valid_until: 1900000000,
  };

  const sampleAttrs: MachineAttributes = {
    cpu_model: "Intel(R) Core(TM) i9-13900K",
    primary_mac: "00:1a:2b:3c:4d:5e",
    system_uuid: "12345678-1234-1234-1234-123456789abc",
  };
  const boundMachineId = deriveMachineId(sampleAttrs);

  const baseHeader: OfflineLicenseHeader = {
    alg: "EdDSA",
    crv: "Ed25519",
    typ: "CDAS-OFFLINE-LICENSE",
    kid: "ed25519_test_trusted_01",
    v: 1,
  };

  const basePayload: OfflineLicensePayload = {
    license_id: "lic_9e_test_valid_001",
    schema_version: 1,
    subject: "airgap-node-01",
    tenant_id: "acme-corp",
    issued_at: 1776250000,
    not_before: 1776250000,
    expires_at: 1807790000,
    machine_id: boundMachineId,
    features: ["offline_analysis", "static_proofs"],
    watermark_seq: 10,
    metadata: { tier: "enterprise", seats: 25 },
  };

  const nowValid = 1776260000; // between issued_at and expires_at

  it("T1: accepts valid license signed by trusted key with matching hardware and valid time", () => {
    const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
    const res = verifyOfflineLicense({
      token,
      trusted_keys: [trustedKey],
      current_time: nowValid,
      machine_attributes: sampleAttrs,
    });

    expect(res.status).toBe("PASS");
    expect(res.reason_code).toBe("LICENSE_VERIFIED");
    expect(res.license_id).toBe("lic_9e_test_valid_001");
    expect(res.partial_rollback_protection).toBe(true);
    expect(res.updated_journal).toBeDefined();
  });

  it("T2: rejects invalid/corrupted signature bytes", () => {
    const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
    const parts = token.split(".");
    // Corrupt the signature segment
    const corruptSig = (parts[2]!.startsWith("A") ? "B" : "A") + parts[2]!.slice(1);
    const corruptToken = `${parts[0]}.${parts[1]}.${corruptSig}`;

    const res = verifyOfflineLicense({
      token: corruptToken,
      trusted_keys: [trustedKey],
      current_time: nowValid,
      machine_attributes: sampleAttrs,
    });

    expect(res.status).toBe("FAIL");
    expect(res.reason_code).toBe("INVALID_SIGNATURE");
  });

  it("T3: rejects stripped signature segment", () => {
    const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
    const parts = token.split(".");
    const stripped = `${parts[0]}.${parts[1]}.`;

    const res = verifyOfflineLicense({
      token: stripped,
      trusted_keys: [trustedKey],
      current_time: nowValid,
      machine_attributes: sampleAttrs,
    });

    expect(res.status).toBe("FAIL");
    expect(res.reason_code).toBe("MALFORMED_FORMAT");
  });

  it("T4: rejects legitimate contents signed by foreign untrusted Ed25519 key", () => {
    // Header claims trusted kid, but signature made with foreign key
    const foreignToken = signOfflineLicense(baseHeader, basePayload, TOKEN_FOREIGN_ED25519_JWK.priv as unknown as JsonWebKey);

    const res = verifyOfflineLicense({
      token: foreignToken,
      trusted_keys: [trustedKey],
      current_time: nowValid,
      machine_attributes: sampleAttrs,
    });

    expect(res.status).toBe("FAIL");
    expect(res.reason_code).toBe("INVALID_SIGNATURE");
  });

  it("T4b: rejects foreign key ID not in trusted keys catalog", () => {
    const foreignHeader: OfflineLicenseHeader = {
      ...baseHeader,
      kid: "foreign-ed25519-kid",
    };
    const foreignToken = signOfflineLicense(foreignHeader, basePayload, TOKEN_FOREIGN_ED25519_JWK.priv as unknown as JsonWebKey);

    const res = verifyOfflineLicense({
      token: foreignToken,
      trusted_keys: [trustedKey],
      current_time: nowValid,
      machine_attributes: sampleAttrs,
    });

    expect(res.status).toBe("FAIL");
    expect(res.reason_code).toBe("UNTRUSTED_KEY");
  });

  describe("T5: Signed field tampering (every single signed field altered under original signature)", () => {
    const origToken = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
    const [, , origSig] = origToken.split(".");

    function tamperPayloadAndTest(mutatedPayload: Record<string, unknown>): void {
      const hEnc = Buffer.from(JSON.stringify(baseHeader)).toString("base64url");
      const pEnc = Buffer.from(JSON.stringify(mutatedPayload)).toString("base64url");
      const tamperedToken = `${hEnc}.${pEnc}.${origSig}`;

      const res = verifyOfflineLicense({
        token: tamperedToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });

      expect(res.status).toBe("FAIL");
      // Either cryptographic signature verification fails over tampered payload or field check catches it
      expect(["INVALID_SIGNATURE", "TAMPERED_PAYLOAD"]).toContain(res.reason_code);
    }

    it("tampering license_id", () => {
      tamperPayloadAndTest({ ...basePayload, license_id: "lic_tampered_999" });
    });

    it("tampering schema_version", () => {
      tamperPayloadAndTest({ ...basePayload, schema_version: 2 });
    });

    it("tampering subject", () => {
      tamperPayloadAndTest({ ...basePayload, subject: "hacked-node" });
    });

    it("tampering tenant_id", () => {
      tamperPayloadAndTest({ ...basePayload, tenant_id: "evil-corp" });
    });

    it("tampering issued_at", () => {
      tamperPayloadAndTest({ ...basePayload, issued_at: 1700000000 });
    });

    it("tampering not_before", () => {
      tamperPayloadAndTest({ ...basePayload, not_before: 1700000000 });
    });

    it("tampering expires_at", () => {
      tamperPayloadAndTest({ ...basePayload, expires_at: 1999999999 });
    });

    it("tampering machine_id", () => {
      tamperPayloadAndTest({ ...basePayload, machine_id: "0000000000000000000000000000000000000000000000000000000000000000" });
    });

    it("tampering features", () => {
      tamperPayloadAndTest({ ...basePayload, features: ["offline_analysis", "static_proofs", "unauthorized_feature"] });
    });

    it("tampering watermark_seq", () => {
      tamperPayloadAndTest({ ...basePayload, watermark_seq: 9999 });
    });

    it("tampering metadata", () => {
      tamperPayloadAndTest({ ...basePayload, metadata: { tier: "unlimited", seats: 10000 } });
    });
  });

  describe("T6: Malformed formats", () => {
    it("rejects 2 segments token", () => {
      const res = verifyOfflineLicense({
        token: "header.payload",
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });

    it("rejects 4 segments token", () => {
      const res = verifyOfflineLicense({
        token: "header.payload.sig.extra",
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });

    it("rejects invalid base64url characters", () => {
      const res = verifyOfflineLicense({
        token: "header!@#$.payload.sig",
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });
  });

  describe("T7: Unsupported algorithms & header properties", () => {
    it("rejects alg: none", () => {
      const badHeader = { ...baseHeader, alg: "none" };
      const token = signOfflineLicense(badHeader as unknown as OfflineLicenseHeader, basePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({ token, trusted_keys: [trustedKey], current_time: nowValid });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("UNSUPPORTED_ALG");
    });

    it("rejects alg: HS256", () => {
      const badHeader = { ...baseHeader, alg: "HS256" };
      const token = signOfflineLicense(badHeader as unknown as OfflineLicenseHeader, basePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({ token, trusted_keys: [trustedKey], current_time: nowValid });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("UNSUPPORTED_ALG");
    });

    it("rejects unknown header property", () => {
      const badHeader = { ...baseHeader, critical_extension: true };
      const token = signOfflineLicense(badHeader as unknown as OfflineLicenseHeader, basePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({ token, trusted_keys: [trustedKey], current_time: nowValid });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("UNSUPPORTED_ALG");
    });
  });

  describe("T8–T10: Temporal bounds & stateless clock skew", () => {
    const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);

    it("T8: rejects expired license (current_time > expires_at)", () => {
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: basePayload.expires_at + 1000,
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("LICENSE_EXPIRED");
    });

    it("T9: rejects not-yet-valid license (current_time < not_before)", () => {
      const futureActivation = { ...basePayload, issued_at: 1700000000, not_before: 1776250000 };
      const tNotYet = signOfflineLicense(baseHeader, futureActivation, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token: tNotYet,
        trusted_keys: [trustedKey],
        current_time: 1750000000, // after issued_at, but before not_before
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("LICENSE_NOT_YET_VALID");
    });

    it("T10: rejects pre-issuance anomaly (current_time < issued_at)", () => {
      // Modify payload so issued_at > not_before
      const futureIssue = { ...basePayload, not_before: 1700000000, issued_at: 1776250000 };
      const tFuture = signOfflineLicense(baseHeader, futureIssue, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token: tFuture,
        trusted_keys: [trustedKey],
        current_time: 1750000000, // after not_before, but before issued_at
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("CLOCK_SKEW_PRE_ISSUANCE");
    });
  });

  describe("T11–T12: Rollback journal & sequence replay", () => {
    const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
    const secret = "test_journal_secret";

    it("T11: detects monotonic clock rollback when current_time < journal.last_verified_at", () => {
      const jData = {
        schema: "cdas.rollback_journal.v1" as const,
        node_id: boundMachineId,
        last_verified_at: nowValid + 5000, // future recorded watermark
        high_watermark_seq: 10,
        last_license_id: basePayload.license_id,
      };
      const journal: RollbackJournalState = {
        ...jData,
        journal_hmac: computeJournalHmac(jData, secret),
      };

      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid, // earlier than last_verified_at
        machine_attributes: sampleAttrs,
        journal_state: journal,
        hmac_secret: secret,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("CLOCK_ROLLBACK_DETECTED");
    });

    it("T12: rejects stale sequence replay when watermark_seq < journal.high_watermark_seq", () => {
      const jData = {
        schema: "cdas.rollback_journal.v1" as const,
        node_id: boundMachineId,
        last_verified_at: nowValid - 1000,
        high_watermark_seq: 50, // higher than basePayload.watermark_seq (10)
        last_license_id: "lic_prior_higher_seq",
      };
      const journal: RollbackJournalState = {
        ...jData,
        journal_hmac: computeJournalHmac(jData, secret),
      };

      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
        journal_state: journal,
        hmac_secret: secret,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("STALE_LICENSE_SEQUENCE");
    });

    it("allows repeated verification of identical active license (same license_id and same watermark_seq)", () => {
      const jData = {
        schema: "cdas.rollback_journal.v1" as const,
        node_id: boundMachineId,
        last_verified_at: nowValid - 1000,
        high_watermark_seq: 10,
        last_license_id: basePayload.license_id,
      };
      const journal: RollbackJournalState = {
        ...jData,
        journal_hmac: computeJournalHmac(jData, secret),
      };

      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid, // time advances
        machine_attributes: sampleAttrs,
        journal_state: journal,
        hmac_secret: secret,
      });

      expect(res.status).toBe("PASS");
      expect(res.reason_code).toBe("LICENSE_VERIFIED");
      expect(res.updated_journal?.last_verified_at).toBe(nowValid);
      expect(res.updated_journal?.high_watermark_seq).toBe(10);
      expect(res.updated_journal?.last_license_id).toBe(basePayload.license_id);
    });

    it("rejects distinct license presenting same watermark_seq as already recorded license", () => {
      const distinctPayload = { ...basePayload, license_id: "lic_distinct_collision_001" };
      const distinctToken = signOfflineLicense(baseHeader, distinctPayload, trustedPrivJwk);

      const jData = {
        schema: "cdas.rollback_journal.v1" as const,
        node_id: boundMachineId,
        last_verified_at: nowValid - 1000,
        high_watermark_seq: 10,
        last_license_id: basePayload.license_id, // different license previously consumed seq 10
      };
      const journal: RollbackJournalState = {
        ...jData,
        journal_hmac: computeJournalHmac(jData, secret),
      };

      const res = verifyOfflineLicense({
        token: distinctToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
        journal_state: journal,
        hmac_secret: secret,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("STALE_LICENSE_SEQUENCE");
      expect(res.details).toContain("already been consumed");
    });

    it("accepts renewal/updated license with strictly higher watermark_seq", () => {
      const renewalPayload = { ...basePayload, license_id: "lic_renewal_002", watermark_seq: 11 };
      const renewalToken = signOfflineLicense(baseHeader, renewalPayload, trustedPrivJwk);

      const jData = {
        schema: "cdas.rollback_journal.v1" as const,
        node_id: boundMachineId,
        last_verified_at: nowValid - 1000,
        high_watermark_seq: 10,
        last_license_id: basePayload.license_id,
      };
      const journal: RollbackJournalState = {
        ...jData,
        journal_hmac: computeJournalHmac(jData, secret),
      };

      const res = verifyOfflineLicense({
        token: renewalToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
        journal_state: journal,
        hmac_secret: secret,
      });

      expect(res.status).toBe("PASS");
      expect(res.reason_code).toBe("LICENSE_VERIFIED");
      expect(res.updated_journal?.high_watermark_seq).toBe(11);
      expect(res.updated_journal?.last_license_id).toBe("lic_renewal_002");
    });

    it("T17: fails closed on corrupted rollback state HMAC", () => {
      const jData = {
        schema: "cdas.rollback_journal.v1" as const,
        node_id: boundMachineId,
        last_verified_at: nowValid - 1000,
        high_watermark_seq: 5,
        last_license_id: basePayload.license_id,
      };
      const corruptJournal: RollbackJournalState = {
        ...jData,
        journal_hmac: "tampered_corrupt_hmac",
      };

      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
        journal_state: corruptJournal,
        hmac_secret: secret,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("ROLLBACK_STATE_CORRUPT");
    });
  });

  describe("T13–T14: Hardware machine binding", () => {
    const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);

    it("T13: rejects machine binding mismatch on foreign hardware attributes", () => {
      const foreignAttrs: MachineAttributes = {
        cpu_model: "AMD EPYC 7763",
        primary_mac: "aa:bb:cc:dd:ee:ff",
        system_uuid: "99999999-9999-9999-9999-999999999999",
      };

      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: foreignAttrs,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MACHINE_BINDING_MISMATCH");
    });

    it("T14: fails closed when required fingerprint collection is null or missing", () => {
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: null,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("FINGERPRINT_COLLECTION_FAILED");
    });
  });

  describe("T15–T16: Revocation and Key Retirement", () => {
    it("T15a: rejects revoked license ID", () => {
      const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        revoked_license_ids: [basePayload.license_id],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("LICENSE_REVOKED");
    });

    it("T15b: rejects license signed by revoked key", () => {
      const revokedKey: OfflineKey = {
        ...trustedKey,
        status: "REVOKED",
      };
      const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [revokedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("SIGNING_KEY_REVOKED");
    });

    it("T16: rejects license issued using retired key after retirement boundary", () => {
      const retiredKey: OfflineKey = {
        ...trustedKey,
        status: "RETIRED",
        valid_until: 1770000000, // retired prior to basePayload.issued_at (1776250000)
      };
      const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [retiredKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });

      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("RETIRED_KEY_USED");
    });
  });

  describe("T18: Determinism verification", () => {
    it("produces byte-identical outputs across repeated identical runs", () => {
      const token = signOfflineLicense(baseHeader, basePayload, trustedPrivJwk);
      const run1 = JSON.stringify(verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      }));
      const run2 = JSON.stringify(verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      }));

      expect(run1).toBe(run2);
    });
  });

  describe("T28: Non-object and malformed decoded JWS headers", () => {
    const validPayloadEnc = Buffer.from(JSON.stringify(basePayload)).toString("base64url");
    const dummySig = Buffer.from("a".repeat(64)).toString("base64url");

    it("rejects decoded header that is null without uncaught TypeError", () => {
      const nullHeaderToken = `${Buffer.from(JSON.stringify(null)).toString("base64url")}.${validPayloadEnc}.${dummySig}`;
      const res = verifyOfflineLicense({
        token: nullHeaderToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });

    it("rejects decoded header that is an array", () => {
      const arrayHeaderToken = `${Buffer.from(JSON.stringify(["alg", "EdDSA"])).toString("base64url")}.${validPayloadEnc}.${dummySig}`;
      const res = verifyOfflineLicense({
        token: arrayHeaderToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });

    it("rejects decoded header that is a primitive string", () => {
      const stringHeaderToken = `${Buffer.from(JSON.stringify("invalid-string-header")).toString("base64url")}.${validPayloadEnc}.${dummySig}`;
      const res = verifyOfflineLicense({
        token: stringHeaderToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });

    it("rejects decoded header that is a number", () => {
      const numberHeaderToken = `${Buffer.from(JSON.stringify(12345)).toString("base64url")}.${validPayloadEnc}.${dummySig}`;
      const res = verifyOfflineLicense({
        token: numberHeaderToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });

    it("rejects decoded header that is a boolean", () => {
      const boolHeaderToken = `${Buffer.from(JSON.stringify(true)).toString("base64url")}.${validPayloadEnc}.${dummySig}`;
      const res = verifyOfflineLicense({
        token: boolHeaderToken,
        trusted_keys: [trustedKey],
        current_time: nowValid,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("MALFORMED_FORMAT");
    });
  });

  describe("T29: Required machine_id presence and string validation", () => {
    it("rejects payload missing machine_id with TAMPERED_PAYLOAD", () => {
      const payloadWithoutMachine = { ...basePayload };
      delete (payloadWithoutMachine as Record<string, unknown>).machine_id;
      const token = signOfflineLicense(baseHeader, payloadWithoutMachine as OfflineLicensePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("TAMPERED_PAYLOAD");
      expect(res.details).toContain("machine_id");
    });

    it("rejects payload with null machine_id with TAMPERED_PAYLOAD", () => {
      const payloadNullMachine = { ...basePayload, machine_id: null as unknown as string };
      const token = signOfflineLicense(baseHeader, payloadNullMachine as OfflineLicensePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("TAMPERED_PAYLOAD");
      expect(res.details).toContain("machine_id");
    });

    it("rejects payload with number machine_id with TAMPERED_PAYLOAD", () => {
      const payloadNumberMachine = { ...basePayload, machine_id: 12345 as unknown as string };
      const token = signOfflineLicense(baseHeader, payloadNumberMachine as OfflineLicensePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("TAMPERED_PAYLOAD");
      expect(res.details).toContain("machine_id");
    });

    it("rejects payload with boolean machine_id with TAMPERED_PAYLOAD", () => {
      const payloadBoolMachine = { ...basePayload, machine_id: true as unknown as string };
      const token = signOfflineLicense(baseHeader, payloadBoolMachine as OfflineLicensePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("TAMPERED_PAYLOAD");
      expect(res.details).toContain("machine_id");
    });

    it("rejects payload with empty/whitespace string machine_id with TAMPERED_PAYLOAD", () => {
      const payloadEmptyMachine = { ...basePayload, machine_id: "   " };
      const token = signOfflineLicense(baseHeader, payloadEmptyMachine, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("TAMPERED_PAYLOAD");
      expect(res.details).toContain("machine_id");
    });

    it("rejects payload with array machine_id with TAMPERED_PAYLOAD", () => {
      const payloadArrayMachine = { ...basePayload, machine_id: ["mac1", "mac2"] as unknown as string };
      const token = signOfflineLicense(baseHeader, payloadArrayMachine as OfflineLicensePayload, trustedPrivJwk);
      const res = verifyOfflineLicense({
        token,
        trusted_keys: [trustedKey],
        current_time: nowValid,
        machine_attributes: sampleAttrs,
      });
      expect(res.status).toBe("FAIL");
      expect(res.reason_code).toBe("TAMPERED_PAYLOAD");
      expect(res.details).toContain("machine_id");
    });
  });
});
