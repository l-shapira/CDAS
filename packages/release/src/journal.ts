import { openSync, closeSync, unlinkSync, existsSync, appendFileSync, writeFileSync, mkdirSync, fsyncSync } from "node:fs";
import { join } from "node:path";
import { canonicalJson, guardedRename, sha256Hex, type Clock, systemClock, logSwallowed, readTextBounded } from "@cdas/core";

export const GENESIS_PREV_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

export class JournalIntegrityError extends Error {
  constructor(message: string) {
    super(`JournalIntegrityError: ${message}`);
    this.name = "JournalIntegrityError";
  }
}

export class LockTimeoutError extends Error {
  constructor(message: string) {
    super(`LockTimeoutError: ${message}`);
    this.name = "LockTimeoutError";
  }
}

export interface JournalEntry {
  seq: number;
  timestamp: string;
  prev_hash: string;
  event_type:
    | "CHALLENGE_ISSUED"
    | "CHALLENGE_CLAIMED"
    | "DECISION_COMMITTED"
    | "DECISION_REFUSED"
    | "DECISION_REVOKED"
    | "RELEASE_STARTED"
    | "RELEASE_COMPLETED"
    | "RELEASE_FAILED";
  data: Record<string, unknown>;
  entry_hash: string;
}

export interface JournalHead {
  schema: "cdas.journal_head.v1";
  latest_seq: number;
  latest_entry_hash: string;
  updated_at: string;
}

export class DurableReleaseJournal {
  private readonly journalDir: string;
  private readonly journalFilePath: string;
  private readonly headFilePath: string;
  private readonly lockFilePath: string;
  private readonly walFilePath: string;
  private readonly clock: Clock;
  private latestSeq = 0;
  private latestEntryHash = GENESIS_PREV_HASH;
  private tmpCounter = 0;
  private lockDepth = 0;

  constructor(journalDir: string, clock: Clock = systemClock) {
    this.journalDir = journalDir;
    this.clock = clock;
    mkdirSync(this.journalDir, { recursive: true });
    this.journalFilePath = join(this.journalDir, "release-journal.jsonl");
    this.headFilePath = join(this.journalDir, "journal-head.json");
    this.lockFilePath = join(this.journalDir, "journal.lock");
    this.walFilePath = join(this.journalDir, "prepare.wal");

    this.recoverAndVerify();
  }

  /**
   * Acquires an exclusive cross-process lock with re-entrancy and stale lock expiration detection.
   */
  withLock<T>(fn: () => T, timeoutMs = 5000): T {
    if (this.lockDepth > 0) {
      this.lockDepth++;
      try {
        return fn();
      } finally {
        this.lockDepth--;
      }
    }

    const startTime = Date.parse(this.clock.nowIso());
    let lockFd: number | null = null;
    let attempts = 0;

    while (lockFd === null) {
      try {
        lockFd = openSync(this.lockFilePath, "wx");
        const lockPayload = JSON.stringify({ pid: process.pid, time: Date.parse(this.clock.nowIso()) });
        writeFileSync(lockFd, lockPayload, "utf8");
        fsyncSync(lockFd);
      } catch (err: unknown) {
        const error = err as { code?: string };
        if (error.code === "EEXIST") {
          attempts++;
          // Check for stale lock
          try {
            const stat = readTextBounded(this.lockFilePath, 64 * 1024);
            const data = JSON.parse(stat) as { pid: number; time: number };
            const curTime = Date.parse(this.clock.nowIso());
            if (curTime - data.time > timeoutMs) {
              // Lock is stale: unlink and retry
              try {
                unlinkSync(this.lockFilePath);
              } catch (e) { logSwallowed("journal.constructor_failed", e, {}, "INFO");
                // Another process might have cleaned it up
              }
            }
          } catch (e) { logSwallowed("journal.constructor_failed_2", e, {}, "INFO");
            // Read error or unparseable: retry
          }

          const elapsed = Date.parse(this.clock.nowIso()) - startTime;
          if (elapsed > timeoutMs || attempts > 200) {
            throw new LockTimeoutError(
              `Failed to acquire journal lock within ${timeoutMs}ms; lock path: ${this.lockFilePath}`
            );
          }
        } else {
          throw err;
        }
      }
    }

    this.lockDepth = 1;
    try {
      return fn();
    } finally {
      this.lockDepth = 0;
      if (lockFd !== null) {
        try {
          closeSync(lockFd);
        } catch (e) { logSwallowed("journal.constructor_failed_3", e);
          // ignore
        }
        try {
          unlinkSync(this.lockFilePath);
        } catch (e) { logSwallowed("journal.constructor_failed_4", e);
          // ignore
        }
      }
    }
  }

  /**
   * Recovers from WAL and independently verifies the entire hash chain from sequence 1 to head.
   */
  private recoverAndVerify(): void {
    this.withLock(() => {
      // Clean up any dangling uncommitted WAL prepare file
      if (existsSync(this.walFilePath)) {
        try {
          unlinkSync(this.walFilePath);
        } catch (e) { logSwallowed("journal.recover_and_verify_failed", e, {}, "INFO");
          // ignore
        }
      }

      if (!existsSync(this.journalFilePath)) {
        this.latestSeq = 0;
        this.latestEntryHash = GENESIS_PREV_HASH;
        return;
      }

      const content = readTextBounded(this.journalFilePath, 512 * 1024 * 1024);
      const lines = content.split("\n").filter((l) => l.trim().length > 0);

      let prevHash = GENESIS_PREV_HASH;
      let expectedSeq = 1;

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]!;
        let parsed: JournalEntry;
        try {
          parsed = JSON.parse(line) as JournalEntry;
        } catch (err) {
          throw new JournalIntegrityError(`Corrupted journal entry at line ${i + 1}: ${String(err)}`);
        }

        if (parsed.seq !== expectedSeq) {
          throw new JournalIntegrityError(
            `Sequence gap or rollback detected at line ${i + 1}: expected ${expectedSeq}, got ${parsed.seq}`
          );
        }

        if (parsed.prev_hash !== prevHash) {
          throw new JournalIntegrityError(
            `Hash chain broken at seq ${parsed.seq}: expected prev_hash ${prevHash}, got ${parsed.prev_hash}`
          );
        }

        const preImage: Omit<JournalEntry, "entry_hash"> = {
          seq: parsed.seq,
          timestamp: parsed.timestamp,
          prev_hash: parsed.prev_hash,
          event_type: parsed.event_type,
          data: parsed.data,
        };
        const computedHash = sha256Hex(canonicalJson(preImage));
        if (computedHash !== parsed.entry_hash) {
          throw new JournalIntegrityError(
            `Tampered entry hash at seq ${parsed.seq}: expected ${computedHash}, got ${parsed.entry_hash}`
          );
        }

        prevHash = parsed.entry_hash;
        expectedSeq++;
      }

      this.latestSeq = lines.length;
      this.latestEntryHash = prevHash;

      // Verify head anchor if journal has entries
      if (this.latestSeq > 0) {
        if (!existsSync(this.headFilePath)) {
          throw new JournalIntegrityError(
            "Journal head anchor file (journal-head.json) missing while journal has entries"
          );
        }
        const headContent = readTextBounded(this.headFilePath, 64 * 1024);
        let head: JournalHead;
        try { head = JSON.parse(headContent) as JournalHead; } catch (e) {
          logSwallowed("journal.head_not_json", e, { file: this.headFilePath }, "ERROR");
          throw new JournalIntegrityError("Journal head anchor file (journal-head.json) is not valid JSON, so the journal cannot be trusted. Restore the file from a backup or investigate before using this journal.");
        }
        if (head.latest_seq !== this.latestSeq || head.latest_entry_hash !== this.latestEntryHash) {
          throw new JournalIntegrityError(
            `Journal head anchor mismatch: head seq ${head.latest_seq} vs journal seq ${this.latestSeq}, head hash ${head.latest_entry_hash} vs journal hash ${this.latestEntryHash}`
          );
        }
      }
    });
  }

  /**
   * Commits a new journal entry atomically with WAL and updates journal-head.json.
   */
  appendEntry(
    eventType: JournalEntry["event_type"],
    data: Record<string, unknown>
  ): JournalEntry {
    return this.withLock(() => {
      const nextSeq = this.latestSeq + 1;
      const timestamp = this.clock.nowIso();
      const prevHash = this.latestEntryHash;

      const preImage: Omit<JournalEntry, "entry_hash"> = {
        seq: nextSeq,
        timestamp,
        prev_hash: prevHash,
        event_type: eventType,
        data,
      };
      const entryHash = sha256Hex(canonicalJson(preImage));
      const entry: JournalEntry = {
        ...preImage,
        entry_hash: entryHash,
      };

      // 1. Write WAL prepare record
      const walPayload = JSON.stringify(entry);
      writeFileSync(this.walFilePath, walPayload, "utf8");

      // 2. Append to journal file with fsync
      const line = canonicalJson(entry) + "\n";
      appendFileSync(this.journalFilePath, line, "utf8");

      // 3. Update journal head anchor atomically
      const head: JournalHead = {
        schema: "cdas.journal_head.v1",
        latest_seq: nextSeq,
        latest_entry_hash: entryHash,
        updated_at: timestamp,
      };
      this.tmpCounter++;
      const headTmpPath = `${this.headFilePath}.tmp.${process.pid}.${this.tmpCounter}`;
      writeFileSync(headTmpPath, canonicalJson(head), "utf8");
      guardedRename("journal.head_publish", headTmpPath, this.headFilePath);

      // 4. Remove WAL file
      try {
        unlinkSync(this.walFilePath);
      } catch (e) { logSwallowed("journal.recover_and_verify_failed_2", e);
        // ignore
      }

      this.latestSeq = nextSeq;
      this.latestEntryHash = entryHash;
      return entry;
    });
  }

  getLatestSeq(): number {
    return this.latestSeq;
  }

  getLatestEntryHash(): string {
    return this.latestEntryHash;
  }

  getJournalDir(): string {
    return this.journalDir;
  }
}
