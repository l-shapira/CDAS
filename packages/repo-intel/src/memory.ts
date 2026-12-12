import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { z } from "zod";
import { canonicalJson, guardedMkdir, guardedRename, guardedWriteFile, hashJson, readJsonBounded } from "@cdas/core";
import { byCodeUnit } from "./source.js";

/**
 * Verified repository memory (doc §48.13), CDAS-store only. Items are derived by CDAS from deterministic context
 * facts that carry evidence and a commit binding; there is no way to hand-add an item, and nothing is ever written to
 * the reviewed repository. Staleness is computed by re-hashing the evidence files: an item whose evidence changed or
 * disappeared is STALE and must not be used as context until re-derived.
 */

export const MEMORY_SCHEMA = "cdas.repo_memory.v1";
export const MEMORY_CATEGORIES = ["architecture", "patterns", "accepted-exceptions", "prior-findings", "known-boundaries", "security-model", "test-fixtures", "decisions"] as const;
export type MemoryCategory = (typeof MEMORY_CATEGORIES)[number];

const Sha = z.string().regex(/^[0-9a-f]{64}$/);
export const MemoryItemSchema = z.object({
  memory_id: z.string().regex(/^MEM-[0-9a-f]{16}$/),
  category: z.enum(MEMORY_CATEGORIES),
  fact: z.string().min(1),
  evidence: z.array(z.object({ path: z.string(), sha256: Sha, line_start: z.number().nullable(), line_end: z.number().nullable() })).min(1),
  created: z.string(),
  last_verified: z.string(),
  verified_against_commit: z.string().nullable(),
  basis: z.literal("DETERMINISTIC_EXTRACTION"),
  owner: z.literal("CDAS"),
  revalidation_policy: z.literal("REHASH_EVIDENCE_ON_EVERY_USE"),
  derived_from: z.string(),
});
export type MemoryItem = z.infer<typeof MemoryItemSchema>;

export const MemoryFileSchema = z.object({
  schema: z.literal(MEMORY_SCHEMA),
  repo_identity: z.string(),
  items: z.array(MemoryItemSchema),
});
export type MemoryFile = z.infer<typeof MemoryFileSchema>;

export interface MemoryCandidate { category: MemoryCategory; fact: string; derived_from: string; evidence: { path: string; sha256: string; line_start: number | null; line_end: number | null }[] }

export type ItemStatus = "FRESH" | "STALE";
export interface MemoryAssessment { item: MemoryItem; status: ItemStatus; reasons: string[] }

export class MemoryStoreError extends Error {
  constructor(message: string) { super(`MEMORY_STORE: ${message}`); this.name = "MemoryStoreError"; }
}

export function memoryId(c: Pick<MemoryCandidate, "category" | "fact" | "evidence">): string {
  return `MEM-${hashJson({ category: c.category, fact: c.fact, paths: c.evidence.map((e) => e.path).sort(byCodeUnit) }).slice(0, 16)}`;
}

/** Items CDAS derives from evidence-bearing deterministic facts. Facts without evidence are never stored. */
export function deriveItems(cands: readonly MemoryCandidate[], commit: string | null, now: string): MemoryItem[] {
  const out = new Map<string, MemoryItem>();
  for (const c of cands) {
    if (c.evidence.length === 0) continue;
    const id = memoryId(c);
    out.set(id, MemoryItemSchema.parse({
      memory_id: id, category: c.category, fact: c.fact, evidence: [...c.evidence].sort((a, b) => byCodeUnit(a.path, b.path)),
      created: now, last_verified: now, verified_against_commit: commit, basis: "DETERMINISTIC_EXTRACTION", owner: "CDAS",
      revalidation_policy: "REHASH_EVIDENCE_ON_EVERY_USE", derived_from: c.derived_from,
    }));
  }
  return [...out.values()].sort((a, b) => byCodeUnit(a.memory_id, b.memory_id));
}

/** `current` maps bound path → sha256 (absent = no longer bound/in scope). Excluded paths are STALE, never read. */
export function assess(items: readonly MemoryItem[], current: ReadonlyMap<string, string>): MemoryAssessment[] {
  return items.map((item) => {
    const reasons: string[] = [];
    for (const e of item.evidence) {
      const now = current.get(e.path);
      if (now === undefined) reasons.push(`${e.path}: no longer bound or not in review scope`);
      else if (now !== e.sha256) reasons.push(`${e.path}: content changed since verification`);
    }
    return { item, status: reasons.length ? "STALE" as const : "FRESH" as const, reasons };
  });
}

/* ---------- CDAS-owned persistence (never inside the reviewed repository) ---------- */

export function memoryPath(storeDir: string, repoIdentity: string): string {
  return join(storeDir, `${hashJson({ repo: repoIdentity }).slice(0, 32)}.memory.json`);
}

/** Physical path: symlinks/junctions resolved for the deepest existing ancestor, the not-yet-created remainder appended. */
function physicalPath(p: string): string {
  let head = resolve(p);
  const tail: string[] = [];
  for (;;) {
    try { return join(realpathSync.native(head), ...tail); } catch (e) {
      const parent = dirname(head);
      if (parent === head) throw new MemoryStoreError(`cannot resolve '${p}': ${(e as Error).message}`);
      tail.unshift(basename(head));
      head = parent;
    }
  }
}

export function assertOutsideRepo(storeDir: string, repoRoot: string): void {
  if (!isAbsolute(storeDir)) throw new MemoryStoreError(`store directory must be absolute: '${storeDir}'`);
  // Compare resolved physical paths, not the spelling: a link, junction, `..` or case variant cannot smuggle the store in.
  const fold = (s: string): string => (process.platform === "win32" ? s.toLowerCase() : s);
  const rel = relative(fold(physicalPath(repoRoot)), fold(physicalPath(storeDir)));
  if (rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)))
    throw new MemoryStoreError(`refusing to place CDAS memory inside the reviewed repository (${storeDir})`);
}

export function loadMemory(storeDir: string, repoIdentity: string): MemoryFile | null {
  const p = memoryPath(storeDir, repoIdentity);
  if (!existsSync(p)) return null;
  let raw: unknown;
  try { raw = readJsonBounded(p); } catch (e) { throw new MemoryStoreError(`${p} is not valid JSON: ${(e as Error).message}`); }
  const r = MemoryFileSchema.safeParse(raw);
  if (!r.success) throw new MemoryStoreError(`${p} failed schema validation: ${r.error.message}`);
  if (r.data.repo_identity !== repoIdentity) throw new MemoryStoreError(`${p} belongs to a different repository identity`);
  return r.data;
}

/** CDAS-only write. Existing items re-derived keep `created`; items not re-derived are kept (and will assess STALE if changed). */
export function saveMemory(storeDir: string, repoRoot: string, repoIdentity: string, derived: readonly MemoryItem[]): MemoryFile {
  assertOutsideRepo(storeDir, repoRoot);
  const prior = loadMemory(storeDir, repoIdentity);
  const merged = new Map<string, MemoryItem>((prior?.items ?? []).map((i) => [i.memory_id, i]));
  for (const d of derived) {
    const old = merged.get(d.memory_id);
    merged.set(d.memory_id, old ? { ...d, created: old.created } : d);
  }
  const file = MemoryFileSchema.parse({ schema: MEMORY_SCHEMA, repo_identity: repoIdentity, items: [...merged.values()].sort((a, b) => byCodeUnit(a.memory_id, b.memory_id)) });
  const p = memoryPath(storeDir, repoIdentity);
  guardedMkdir("repo_memory.mkdir", dirname(p));
  const tmp = `${p}.tmp`;
  guardedWriteFile("repo_memory.write", tmp, `${canonicalJson(file)}\n`, "utf8");
  guardedRename("repo_memory.publish", tmp, p);
  return file;
}
