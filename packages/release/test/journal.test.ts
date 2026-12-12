import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  DurableReleaseJournal,
  JournalIntegrityError,
  GENESIS_PREV_HASH,
} from "../src/journal.js";

describe("Stage 14 Durable Monotonic Journal & Integrity Verification", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "cdas-stage14-journal-test-"));
  });

  afterEach(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  it("initializes empty journal at genesis hash", () => {
    const journal = new DurableReleaseJournal(tempDir);
    expect(journal.getLatestSeq()).toBe(0);
    expect(journal.getLatestEntryHash()).toBe(GENESIS_PREV_HASH);
  });

  it("appends entries with monotonic sequence numbers and hash-chaining", () => {
    const journal = new DurableReleaseJournal(tempDir);

    const e1 = journal.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-1" });
    expect(e1.seq).toBe(1);
    expect(e1.prev_hash).toBe(GENESIS_PREV_HASH);

    const e2 = journal.appendEntry("CHALLENGE_CLAIMED", { challenge_id: "CHAL-1" });
    expect(e2.seq).toBe(2);
    expect(e2.prev_hash).toBe(e1.entry_hash);

    const e3 = journal.appendEntry("DECISION_COMMITTED", { receipt_id: "REC-1" });
    expect(e3.seq).toBe(3);
    expect(e3.prev_hash).toBe(e2.entry_hash);

    expect(journal.getLatestSeq()).toBe(3);
    expect(journal.getLatestEntryHash()).toBe(e3.entry_hash);
  });

  it("re-opens and independently verifies the chain on restart", () => {
    const j1 = new DurableReleaseJournal(tempDir);
    j1.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-100" });
    const e2 = j1.appendEntry("DECISION_COMMITTED", { receipt_id: "REC-100" });

    // Simulate restart with a new instance
    const j2 = new DurableReleaseJournal(tempDir);
    expect(j2.getLatestSeq()).toBe(2);
    expect(j2.getLatestEntryHash()).toBe(e2.entry_hash);
  });

  it("detects tampered entry content and fails closed (JournalIntegrityError)", () => {
    const j1 = new DurableReleaseJournal(tempDir);
    j1.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-ORIG" });
    j1.appendEntry("DECISION_COMMITTED", { receipt_id: "REC-ORIG" });

    // Tamper with the first line in the journal file
    const journalPath = join(tempDir, "release-journal.jsonl");
    const content = readFileSync(journalPath, "utf8");
    const tampered = content.replace("CHAL-ORIG", "CHAL-EVIL");
    writeFileSync(journalPath, tampered, "utf8");

    // Re-opening must throw JournalIntegrityError
    expect(() => new DurableReleaseJournal(tempDir)).toThrow(JournalIntegrityError);
  });

  it("detects journal truncation rollback and fails closed", () => {
    const j1 = new DurableReleaseJournal(tempDir);
    j1.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-1" });
    j1.appendEntry("CHALLENGE_CLAIMED", { challenge_id: "CHAL-1" });
    j1.appendEntry("DECISION_COMMITTED", { receipt_id: "REC-1" });

    // Truncate last line from journal file without updating head
    const journalPath = join(tempDir, "release-journal.jsonl");
    const lines = readFileSync(journalPath, "utf8").split("\n").filter(Boolean);
    writeFileSync(journalPath, lines.slice(0, 2).join("\n") + "\n", "utf8");

    // Re-opening must detect discrepancy between journal and journal-head.json
    expect(() => new DurableReleaseJournal(tempDir)).toThrow(JournalIntegrityError);
  });

  it("detects missing journal-head.json when entries exist", () => {
    const j1 = new DurableReleaseJournal(tempDir);
    j1.appendEntry("CHALLENGE_ISSUED", { challenge_id: "CHAL-1" });

    // Delete head file
    rmSync(join(tempDir, "journal-head.json"));

    // Re-opening must throw
    expect(() => new DurableReleaseJournal(tempDir)).toThrow(JournalIntegrityError);
  });
});
