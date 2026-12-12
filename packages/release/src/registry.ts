import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalJson, type Clock, systemClock, logSwallowed, readJsonBounded } from "@cdas/core";
import {
  DecisionReceipt,
  DecisionReceiptSchema,
  DecisionChallenge,
  DecisionChallengeSchema,
} from "./schemas.js";
import { DurableReleaseJournal } from "./journal.js";

export class DecisionRegistryError extends Error {
  constructor(message: string) {
    super(`DecisionRegistryError: ${message}`);
    this.name = "DecisionRegistryError";
  }
}

export class ChallengeReplayError extends Error {
  constructor(message: string) {
    super(`ChallengeReplayError: ${message}`);
    this.name = "ChallengeReplayError";
  }
}

export class ChallengeExpiredError extends Error {
  constructor(message: string) {
    super(`ChallengeExpiredError: ${message}`);
    this.name = "ChallengeExpiredError";
  }
}

interface StoredChallenge {
  challenge: DecisionChallenge;
  consumed: boolean;
  consumedAt?: string;
}

export class DecisionRegistry {
  private challenges = new Map<string, StoredChallenge>();
  private consumedNonces = new Set<string>();
  private receipts = new Map<string, DecisionReceipt>();
  private activeCandidateReceipts = new Map<string, string>(); // candidate_id -> receipt_id
  private journal: DurableReleaseJournal;
  private readonly clock: Clock;
  private readonly challengesDir: string;
  private readonly receiptsDir: string;

  constructor(journal: DurableReleaseJournal, clock: Clock = systemClock) {
    this.journal = journal;
    this.clock = clock;
    const baseDir = this.journal.getJournalDir();
    this.challengesDir = join(baseDir, "challenges");
    this.receiptsDir = join(baseDir, "receipts");
    mkdirSync(this.challengesDir, { recursive: true });
    mkdirSync(this.receiptsDir, { recursive: true });
  }

  /**
   * Registers a fresh ephemeral presence challenge with a bounded TTL.
   */
  registerChallenge(challenge: DecisionChallenge): DecisionChallenge {
    const parsed = DecisionChallengeSchema.parse(challenge);
    if (this.challenges.has(parsed.challenge_id)) {
      throw new DecisionRegistryError(`Challenge ID '${parsed.challenge_id}' is already registered`);
    }
    if (this.consumedNonces.has(parsed.nonce)) {
      throw new ChallengeReplayError(`Nonce '${parsed.nonce}' has already been consumed`);
    }

    const record = {
      challenge: parsed,
      consumed: false,
    };
    this.challenges.set(parsed.challenge_id, record);

    const challengePath = join(this.challengesDir, `${parsed.challenge_id}.json`);
    writeFileSync(challengePath, canonicalJson(record), "utf8");

    this.journal.appendEntry("CHALLENGE_ISSUED", {
      challenge_id: parsed.challenge_id,
      candidate_id: parsed.candidate_id,
      nonce: parsed.nonce,
      expires_at: parsed.expires_at,
    });

    return parsed;
  }

  private loadChallengeFromDisk(challengeId: string): StoredChallenge | undefined {
    const p = join(this.challengesDir, `${challengeId}.json`);
    if (existsSync(p)) {
      try {
        const raw = readJsonBounded(p) as StoredChallenge;
        this.challenges.set(challengeId, raw);
        if (raw.consumed) {
          this.consumedNonces.add(raw.challenge.nonce);
        }
        return raw;
      } catch (e) { logSwallowed("registry.load_challenge_from_disk_failed", e, {}, "INFO");
        return undefined;
      }
    }
    return undefined;
  }

  /**
   * Retrieves an active challenge, ensuring it exists and is not expired.
   */
  getChallenge(challengeId: string): DecisionChallenge {
    const item = this.challenges.get(challengeId) ?? this.loadChallengeFromDisk(challengeId);
    if (!item) {
      throw new DecisionRegistryError(`Challenge '${challengeId}' not found`);
    }
    const now = this.clock.nowIso();
    if (now > item.challenge.expires_at) {
      throw new ChallengeExpiredError(`Challenge '${challengeId}' expired at ${item.challenge.expires_at}`);
    }
    return item.challenge;
  }

  /**
   * Atomically claims and consumes a challenge nonce.
   * If already consumed, throws ChallengeReplayError immediately.
   */
  claimChallengeNonce(challengeId: string, nonce: string): DecisionChallenge {
    return this.journal.withLock(() => {
      const item = this.challenges.get(challengeId) ?? this.loadChallengeFromDisk(challengeId);
      if (!item) {
        throw new DecisionRegistryError(`Challenge '${challengeId}' not found`);
      }
      if (item.consumed) {
        throw new ChallengeReplayError(`Challenge '${challengeId}' has already been consumed`);
      }
      if (this.consumedNonces.has(nonce)) {
        throw new ChallengeReplayError(`Nonce '${nonce}' has already been claimed or consumed`);
      }
      if (item.challenge.nonce !== nonce) {
        throw new DecisionRegistryError(`Nonce mismatch for challenge '${challengeId}'`);
      }
      const now = this.clock.nowIso();
      if (now > item.challenge.expires_at) {
        throw new ChallengeExpiredError(`Challenge '${challengeId}' expired at ${item.challenge.expires_at}`);
      }

      item.consumed = true;
      item.consumedAt = now;
      this.consumedNonces.add(nonce);

      const challengePath = join(this.challengesDir, `${challengeId}.json`);
      writeFileSync(challengePath, canonicalJson(item), "utf8");

      this.journal.appendEntry("CHALLENGE_CLAIMED", {
        challenge_id: challengeId,
        nonce,
        claimed_at: now,
      });

      return item.challenge;
    });
  }

  /**
   * Commits a verified decision receipt into the trusted registry and durable journal.
   */
  commitDecisionReceipt(receipt: DecisionReceipt): DecisionReceipt {
    return this.journal.withLock(() => {
      const parsed = DecisionReceiptSchema.parse(receipt);
      if (this.receipts.has(parsed.receipt_id) || existsSync(join(this.receiptsDir, `${parsed.receipt_id}.json`))) {
        throw new DecisionRegistryError(`Receipt ID '${parsed.receipt_id}' already committed`);
      }

      // Verify nonce is tracked as consumed
      if (!this.consumedNonces.has(parsed.decision.nonce)) {
        throw new DecisionRegistryError(
          `Decision nonce '${parsed.decision.nonce}' was not claimed through trusted protocol`
        );
      }

      // Append to monotonic audit journal
      const entry = this.journal.appendEntry("DECISION_COMMITTED", {
        receipt_id: parsed.receipt_id,
        candidate_id: parsed.candidate.candidate_id,
        decision: parsed.decision.value,
        reviewer_id: parsed.decision.reviewer_id,
        signed_payload_digest: parsed.decision.signed_payload_digest,
      });

      const finalReceipt: DecisionReceipt = {
        ...parsed,
        lifecycle: {
          ...parsed.lifecycle,
          journal_seq: entry.seq,
          journal_entry_hash: entry.entry_hash,
        },
      };

      this.receipts.set(finalReceipt.receipt_id, finalReceipt);
      this.activeCandidateReceipts.set(
        finalReceipt.candidate.candidate_id,
        finalReceipt.receipt_id
      );

      const receiptPath = join(this.receiptsDir, `${finalReceipt.receipt_id}.json`);
      writeFileSync(receiptPath, canonicalJson(finalReceipt), "utf8");

      return finalReceipt;
    });
  }

  getReceipt(receiptId: string): DecisionReceipt | undefined {
    let receipt = this.receipts.get(receiptId);
    if (!receipt) {
      const p = join(this.receiptsDir, `${receiptId}.json`);
      if (existsSync(p)) {
        try {
          receipt = DecisionReceiptSchema.parse(readJsonBounded(p));
          this.receipts.set(receiptId, receipt);
          this.activeCandidateReceipts.set(receipt.candidate.candidate_id, receiptId);
        } catch (e) { logSwallowed("registry.get_receipt_failed", e, {}, "INFO");
          // ignore unparseable
        }
      }
    }
    return receipt;
  }

  getReceiptForCandidate(candidateId: string): DecisionReceipt | undefined {
    const receiptId = this.activeCandidateReceipts.get(candidateId);
    if (receiptId) return this.getReceipt(receiptId);
    return undefined;
  }

  /**
   * Revokes an existing decision receipt by an authorized security administrator.
   */
  revokeReceipt(receiptId: string, reason: string, adminKeyId: string): DecisionReceipt {
    return this.journal.withLock(() => {
      const receipt = this.getReceipt(receiptId);
      if (!receipt) {
        throw new DecisionRegistryError(`Receipt '${receiptId}' not found for revocation`);
      }
      if (receipt.lifecycle.status === "REVOKED") {
        return receipt;
      }

      this.journal.appendEntry("DECISION_REVOKED", {
        receipt_id: receiptId,
        candidate_id: receipt.candidate.candidate_id,
        reason,
        admin_key_id: adminKeyId,
      });

      const updated: DecisionReceipt = {
        ...receipt,
        lifecycle: {
          ...receipt.lifecycle,
          status: "REVOKED",
        },
      };

      this.receipts.set(receiptId, updated);
      const receiptPath = join(this.receiptsDir, `${receiptId}.json`);
      writeFileSync(receiptPath, canonicalJson(updated), "utf8");

      return updated;
    });
  }

  isNonceConsumed(nonce: string): boolean {
    return this.consumedNonces.has(nonce);
  }
}
