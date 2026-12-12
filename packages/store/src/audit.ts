import { appendFileSync, existsSync, readFileSync, statSync } from "node:fs";
import { DEFAULT_LIMITS, canonicalJson, enforceLimit, hashJson, type Clock, type Limits } from "@cdas/core";
import { AuditEntrySchema, type AuditEntry } from "./schemas.js";

/** Append-only, hash-chained audit log (doc §7). Existing lines are never rewritten. */

export const GENESIS = "0".repeat(64);

export class AuditIntegrityError extends Error {
  constructor(readonly path: string, readonly line: number, message: string) {
    super(`audit ${path}:${line}: ${message}`);
    this.name = "AuditIntegrityError";
  }
}

export function entryHash(e: Omit<AuditEntry, "hash">): string {
  return hashJson({ seq: e.seq, prev_hash: e.prev_hash, at: e.at, kind: e.kind, data: e.data });
}

/** Read and verify the whole chain; throws on any break. */
export function readAudit(path: string, limits: Limits = DEFAULT_LIMITS): AuditEntry[] {
  if (!existsSync(path)) return [];
  enforceLimit(limits, "maxAuditBytes", statSync(path).size, `audit ${path}`);
  const text = readFileSync(path, "utf8");
  if (text.length > 0 && !text.endsWith("\n")) throw new AuditIntegrityError(path, 0, "truncated final line");
  const lines = text.split("\n").slice(0, -1);
  enforceLimit(limits, "maxAuditEntries", lines.length, `audit ${path}`);
  const out: AuditEntry[] = [];
  let prev = GENESIS;
  lines.forEach((line, i) => {
    let raw: unknown;
    try { raw = JSON.parse(line); } catch { throw new AuditIntegrityError(path, i + 1, "unparseable"); }
    const p = AuditEntrySchema.safeParse(raw);
    if (!p.success) throw new AuditIntegrityError(path, i + 1, p.error.message);
    const e = p.data;
    if (e.seq !== i) throw new AuditIntegrityError(path, i + 1, `seq ${e.seq} != ${i}`);
    if (e.prev_hash !== prev) throw new AuditIntegrityError(path, i + 1, "chain broken (prev_hash)");
    if (entryHash(e) !== e.hash) throw new AuditIntegrityError(path, i + 1, "entry hash mismatch (tampered)");
    if (canonicalJson(e) !== line) throw new AuditIntegrityError(path, i + 1, "non-canonical line");
    prev = e.hash;
    out.push(e);
  });
  return out;
}

export class AuditLog {
  constructor(private readonly path: string, private readonly clock: Clock, private readonly limits: Limits = DEFAULT_LIMITS) {}

  entries(): AuditEntry[] {
    return readAudit(this.path, this.limits);
  }

  /** Fail before side effects if the log cannot take `n` more entries. */
  assertCapacity(n: number, where: string): void {
    enforceLimit(this.limits, "maxAuditEntries", this.entries().length + n, where);
  }

  append(kind: AuditEntry["kind"], data: unknown): AuditEntry {
    const all = this.entries();
    enforceLimit(this.limits, "maxAuditEntries", all.length + 1, `audit append ${this.path}`);
    const last = all[all.length - 1];
    const partial = { seq: all.length, prev_hash: last ? last.hash : GENESIS, at: this.clock.nowIso(), kind, data };
    const e: AuditEntry = { ...partial, hash: entryHash(partial) };
    appendFileSync(this.path, `${canonicalJson(e)}\n`, "utf8");
    return e;
  }
}
