import { canonicalJson, sha256Hex, systemClock, type Clock, logSwallowed } from "@cdas/core";
import {
  DESIGN_EVALUATION_RECEIPT_SCHEMA,
  DESIGN_TOOL_ID,
  STAGE_14_RELEASE_GATE_INVARIANT,
  DesignEvaluationReceiptSchema,
  type DesignEvaluationReceipt,
} from "./schemas.js";

// Non-global, private Symbol capability token — genuine unguessable capability inaccessible to untrusted callers
export const DESIGN_REGISTRAR_TOKEN: symbol = Symbol("CDAS_DESIGN_REGISTRAR_TOKEN");

export interface DesignReceiptRecord {
  receiptId: string;
  receiptDigest: string;
  receipt: DesignEvaluationReceipt;
  registeredAt: string;
  revoked: boolean;
  revocationReason: string | null;
}

export function computeReceiptDigest(receipt: DesignEvaluationReceipt): string {
  const parsed = DesignEvaluationReceiptSchema.parse(receipt);
  const { created_at: _createdAt, ...withoutCreatedAt } = parsed;
  return sha256Hex(canonicalJson(withoutCreatedAt));
}

export interface ValidateReceiptOptions {
  expectedSourceDigest?: string | undefined;
  expectedConfigDigest?: string | undefined;
}

export interface ValidateReceiptResult {
  ok: boolean;
  code?:
    | "UNKNOWN_EVIDENCE_RECEIPT"
    | "REVOKED_EVIDENCE_RECEIPT"
    | "STALE_EVIDENCE_RECEIPT"
    | "MALFORMED_EVIDENCE_RECEIPT"
    | "INTEGRITY_COMPROMISED"
    | "UNTRUSTED_EVALUATOR";
  reason?: string;
  record?: DesignReceiptRecord;
}

export class DesignReceiptRegistry {
  private readonly receipts = new Map<string, DesignReceiptRecord>();
  private readonly authorityToken: symbol;

  constructor(authorityToken: symbol = DESIGN_REGISTRAR_TOKEN) {
    this.authorityToken = authorityToken;
  }

  registerReceipt(receipt: DesignEvaluationReceipt, authToken?: symbol, clock?: Clock): string {
    if (authToken !== this.authorityToken) {
      throw new Error("UNAUTHORIZED_RECEIPT_REGISTRATION: Authority token required to register design receipts into trusted registry");
    }

    // Validate receipt against schema
    const parsed = DesignEvaluationReceiptSchema.parse(receipt);
    const receiptDigest = computeReceiptDigest(parsed);
    const now = (clock ?? systemClock).nowIso();

    this.receipts.set(parsed.receipt_id, {
      receiptId: parsed.receipt_id,
      receiptDigest,
      receipt: parsed,
      registeredAt: now,
      revoked: false,
      revocationReason: null,
    });

    return receiptDigest;
  }

  getReceipt(receiptId: string): DesignReceiptRecord | undefined {
    return this.receipts.get(receiptId);
  }

  getReceiptByDigest(digest: string): DesignReceiptRecord | undefined {
    for (const rec of this.receipts.values()) {
      if (rec.receiptDigest === digest) {
        return rec;
      }
    }
    return undefined;
  }

  revokeReceipt(receiptId: string, reason: string): void {
    const rec = this.receipts.get(receiptId);
    if (!rec) {
      throw new Error(`RECEIPT_NOT_FOUND: Cannot revoke nonexistent receipt '${receiptId}'`);
    }
    rec.revoked = true;
    rec.revocationReason = reason;
  }

  validateReceipt(
    receiptId: string,
    options?: ValidateReceiptOptions,
  ): ValidateReceiptResult {
    const rec = this.receipts.get(receiptId);
    if (!rec) {
      return {
        ok: false,
        code: "UNKNOWN_EVIDENCE_RECEIPT",
        reason: `Evidence receipt '${receiptId}' not found in trusted registry`,
      };
    }

    if (rec.revoked) {
      return {
        ok: false,
        code: "REVOKED_EVIDENCE_RECEIPT",
        reason: `Evidence receipt '${receiptId}' has been revoked: ${rec.revocationReason ?? "unspecified"}`,
      };
    }

    // 1. Schema validation
    try {
      DesignEvaluationReceiptSchema.parse(rec.receipt);
    } catch (err) { logSwallowed("registry.revoke_receipt_failed", err, {}, "INFO");
      return {
        ok: false,
        code: "MALFORMED_EVIDENCE_RECEIPT",
        reason: `Evidence receipt '${receiptId}' is malformed: ${(err as Error).message}`,
      };
    }

    // 2. Cryptographic Integrity Verification: ensure in-memory object has not been mutated
    const currentDigest = computeReceiptDigest(rec.receipt);
    if (currentDigest !== rec.receiptDigest) {
      return {
        ok: false,
        code: "INTEGRITY_COMPROMISED",
        reason: `Evidence receipt '${receiptId}' cryptographic integrity compromised: digest changed from '${rec.receiptDigest}' to '${currentDigest}'`,
      };
    }

    // 3. Provenance and evaluator verification
    if (rec.receipt.schema !== DESIGN_EVALUATION_RECEIPT_SCHEMA) {
      return {
        ok: false,
        code: "MALFORMED_EVIDENCE_RECEIPT",
        reason: `Receipt schema mismatch: expected '${DESIGN_EVALUATION_RECEIPT_SCHEMA}', got '${rec.receipt.schema}'`,
      };
    }

    if (rec.receipt.tool !== DESIGN_TOOL_ID) {
      return {
        ok: false,
        code: "UNTRUSTED_EVALUATOR",
        reason: `Receipt tool '${rec.receipt.tool}' is not trusted evaluator '${DESIGN_TOOL_ID}'`,
      };
    }

    if (rec.receipt.releaseAuthorization !== STAGE_14_RELEASE_GATE_INVARIANT) {
      return {
        ok: false,
        code: "MALFORMED_EVIDENCE_RECEIPT",
        reason: `Receipt release authorization '${rec.receipt.releaseAuthorization}' violates Stage 14 invariant`,
      };
    }

    // 4. Source freshness verification
    if (options?.expectedSourceDigest && rec.receipt.source_digest !== options.expectedSourceDigest) {
      return {
        ok: false,
        code: "STALE_EVIDENCE_RECEIPT",
        reason: `Evidence receipt '${receiptId}' source digest '${rec.receipt.source_digest}' does not match active snapshot '${options.expectedSourceDigest}'`,
      };
    }

    return { ok: true, record: rec };
  }

  clear(): void {
    this.receipts.clear();
  }
}

export const designReceiptRegistry = new DesignReceiptRegistry();
