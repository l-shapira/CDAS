import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  mkdtempSync,
  rmSync,
  writeFileSync,
  readFileSync,
  unlinkSync,
  cpSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fixedClock } from "@cdas/core";
import {
  DurableReleaseJournal,
  JournalIntegrityError,
  JournalEntry,
} from "../src/journal.js";
import { DecisionRegistry, ChallengeReplayError } from "../src/registry.js";
import { canonicalJson, sha256Hex } from "@cdas/core";

describe("Stage 14 Persistence Crash Recovery & Rollback Threat Boundary", () => {
  let tempDir: string;
  const testClock = fixedClock("2026-10-20T12:00:00.000Z");

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "cdas-stage14-persist-"));
  });

  afterEach(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  it("Boundary 1: recovers cleanly from crash after WAL prepare write before journal append", () => {
    const journal1 = new DurableReleaseJournal(tempDir, testClock);
    journal1.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-1" });
    expect(journal1.getLatestSeq()).toBe(1);

    // Simulate crash: write an uncommitted prepare.wal record for seq 2
    const walPath = join(tempDir, "prepare.wal");
    const uncommittedEntry = {
      seq: 2,
      timestamp: testClock.nowIso(),
      prev_hash: journal1.getLatestEntryHash(),
      event_type: "DECISION_COMMITTED",
      data: { candidate_id: "CAND-CRASH" },
    };
    writeFileSync(walPath, JSON.stringify(uncommittedEntry), "utf8");

    // Crash recovery upon new instance creation
    const journal2 = new DurableReleaseJournal(tempDir, testClock);
    expect(journal2.getLatestSeq()).toBe(1);
    expect(journal2.getLatestEntryHash()).toBe(journal1.getLatestEntryHash());

    // Next append proceeds normally at seq 2
    const entry2 = journal2.appendEntry("CHALLENGE_CLAIMED", { challenge_id: "CHAL-1" });
    expect(entry2.seq).toBe(2);
    expect(entry2.prev_hash).toBe(journal1.getLatestEntryHash());
  });

  it("Boundary 2: fails closed on crash after journal append before head anchor update", () => {
    const journal1 = new DurableReleaseJournal(tempDir, testClock);
    const entry1 = journal1.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-1" });

    // Simulate crash: append raw entry 2 to release-journal.jsonl without updating journal-head.json
    const journalPath = join(tempDir, "release-journal.jsonl");
    const preImage2 = {
      seq: 2,
      timestamp: testClock.nowIso(),
      prev_hash: entry1.entry_hash,
      event_type: "CHALLENGE_CLAIMED" as const,
      data: { challenge_id: "CHAL-1" },
    };
    const entry2: JournalEntry = {
      ...preImage2,
      entry_hash: sha256Hex(canonicalJson(preImage2)),
    };
    writeFileSync(journalPath, readFileSync(journalPath, "utf8") + canonicalJson(entry2) + "\n", "utf8");

    // Journal file now has seq 2, but journal-head.json still has seq 1
    // Restart must detect head anchor mismatch and fail closed
    expect(() => new DurableReleaseJournal(tempDir, testClock)).toThrow(
      JournalIntegrityError
    );
  });

  it("Boundary 3: fails closed if journal head anchor is deleted while journal has entries", () => {
    const journal1 = new DurableReleaseJournal(tempDir, testClock);
    journal1.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-1" });

    // Delete journal-head.json
    const headPath = join(tempDir, "journal-head.json");
    unlinkSync(headPath);

    // Restart must fail closed
    expect(() => new DurableReleaseJournal(tempDir, testClock)).toThrow(
      /Journal head anchor file \(journal-head\.json\) missing/
    );
  });

  it("Boundary 4: prevents double-claiming across restart boundaries", () => {
    const journal = new DurableReleaseJournal(tempDir, testClock);
    const registry = new DecisionRegistry(journal, testClock);

    registry.registerChallenge({
      schema: "cdas.decision_challenge.v1",
      challenge_id: "CHAL-RESTART-1",
      candidate_id: "CAND-1",
      source_snapshot_digest: "1".repeat(64),
      stage13_receipt_id: "REC-13",
      stage13_receipt_digest: "2".repeat(64),
      artifact_digest: "5".repeat(64),
      config_digest: "6".repeat(64),
      policy_digest: "3".repeat(64),
      target_environment: "PRODUCTION",
      nonce: "b".repeat(64),
      created_at: testClock.nowIso(),
      expires_at: "2026-10-20T13:00:00.000Z",
      review_display_hash: "4".repeat(64),
    });

    // Claim nonce
    registry.claimChallengeNonce("CHAL-RESTART-1", "b".repeat(64));

    // Simulate process restart with fresh instances
    const journalRestart = new DurableReleaseJournal(tempDir, testClock);
    const registryRestart = new DecisionRegistry(journalRestart, testClock);

    // Nonce is permanently consumed; replay attempt fails
    expect(() =>
      registryRestart.claimChallengeNonce("CHAL-RESTART-1", "b".repeat(64))
    ).toThrow(ChallengeReplayError);
  });

  it("Boundary 5: verifies threat-model limitation of whole-state directory replacement", () => {
    const journal = new DurableReleaseJournal(tempDir, testClock);
    journal.appendEntry("CHALLENGE_ISSUED", { id: "step-1" });
    journal.appendEntry("CHALLENGE_CLAIMED", { id: "step-1" });

    // Create a snapshot backup of state at seq 2
    const backupDir = mkdtempSync(join(tmpdir(), "cdas-stage14-backup-"));
    cpSync(tempDir, backupDir, { recursive: true });

    // Advance original journal to seq 3
    journal.appendEntry("DECISION_REVOKED", { id: "step-1", reason: "revocation" });
    expect(journal.getLatestSeq()).toBe(3);

    // Simulating privileged root attacker who replaces the entire state directory with older snapshot
    rmSync(tempDir, { recursive: true, force: true });
    cpSync(backupDir, tempDir, { recursive: true });

    // Local hashes verify cleanly because backup at seq 2 is internally consistent
    const rolledBackJournal = new DurableReleaseJournal(tempDir, testClock);
    expect(rolledBackJournal.getLatestSeq()).toBe(2);

    // This test formally proves the documented threat-model limitation:
    // Purely local hashes cannot detect whole-state restoration without an external state anchor (git ref / ledger).
    rmSync(backupDir, { recursive: true, force: true });
  });
});
