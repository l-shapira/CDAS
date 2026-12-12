/**
 * SHA-256 content index, ported from the pattern of LitEx `Services/HashDuplicateChecker.cs` (user decision 2026-10-14):
 * a first-seen index (first claim wins, blank hashes skipped) and a check that never adds the candidate itself, so the
 * caller decides when an item becomes known to later candidates. A candidate's own entry (same label and location) is
 * never reported as a match of itself. This adds no hashing pass of its own: hashes come from the manifests that already
 * carry them. Nothing here modifies a source; a match is reported, never dropped silently.
 *
 * CDAS adaptations: hashes are normalized to lowercase hex (CDAS `sha256Hex`); labels (paths) compare case-sensitively,
 * because a case-only rename is a real change on a case-sensitive filesystem (callers report it with an alert).
 */

export interface HashEntry { sha256: string; label: string; location: string }
export interface HashMatch { sha256: string; label: string; location: string; existing_label: string; existing_location: string }
export type HashIndex = Map<string, { label: string; location: string }>;

const norm = (h: string): string => h.trim().toLowerCase();

export function buildHashIndex(known: Iterable<HashEntry>): HashIndex {
  const index: HashIndex = new Map();
  for (const k of known) addToHashIndex(index, k);
  return index;
}

/** First claim wins; blank hashes are never indexed. */
export function addToHashIndex(index: HashIndex, e: HashEntry): void {
  const h = norm(e.sha256);
  if (h === "" || index.has(h)) return;
  index.set(h, { label: e.label, location: e.location });
}

/** The first-seen entry with the candidate's hash, or null. A candidate never matches its own entry. */
export function checkHash(index: HashIndex, candidate: HashEntry): HashMatch | null {
  const h = norm(candidate.sha256);
  if (h === "") return null;
  const hit = index.get(h);
  if (hit === undefined || (hit.label === candidate.label && hit.location === candidate.location)) return null;
  return { sha256: h, label: candidate.label, location: candidate.location, existing_label: hit.label, existing_location: hit.location };
}
