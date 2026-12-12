import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex, logSwallowed } from "@cdas/core";
import { defaultPolicy, ENVELOPE_FILE_PATH, loadEnvelopes, type Declaration } from "@cdas/repo-intel";
import { decimalTypeMax, integerTypeMax, type EnvelopeView } from "./magnitude.js";

/**
 * The value envelopes the MAGNITUDE family judges against. They come ONLY from the repository's validated
 * `.cdas/envelopes.json` (the same loader, policy and rules as the static stages: the whole file is validated, any error
 * blocks every declaration). A declaration that is not effective is not used. CDAS never supplies a range.
 */
export interface EnvelopeSet {
  path: string;
  /** UNBOUND: present on disk but not part of the bound subject (or changed after binding): not used. */
  status: "ABSENT" | "VALID" | "BLOCKED" | "UNBOUND";
  file_sha256: string | null;
  errors: string[];
  byId: ReadonlyMap<string, EnvelopeView>;
}

const MAX_BYTES = 1024 * 1024;

function view(d: Declaration): EnvelopeView {
  const t = d.logical_type.kind === "list" ? d.logical_type.element : d.logical_type;
  const type_max = t.kind === "integer" ? integerTypeMax(t.bits, t.signed) : decimalTypeMax(t.precision, t.scale);
  return { declaration_id: d.declaration_id, hard: { min: d.envelope.hard.min, max: d.envelope.hard.max }, minor_per_major: d.envelope.quantity.minor_per_major, type_max };
}

function pointerExists(text: string, pointer: string): string | null {
  let cur: unknown;
  try { cur = JSON.parse(text); } catch (e) { logSwallowed("envelopes.pointer_exists_failed", e, {}, "INFO"); return "referenced file is not JSON, so the pointer cannot be resolved"; }
  for (const seg of pointer.split("/").slice(1)) {
    if (cur === null || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, seg)) return `pointer ${pointer} not found`;
    cur = (cur as Record<string, unknown>)[seg];
  }
  return null;
}

/** `bound` maps every bound root-relative path to its sha256. Never throws for file problems. */
export function loadEnvelopeSet(root: string, bound: ReadonlyMap<string, string>): EnvelopeSet {
  const empty = (status: EnvelopeSet["status"], file_sha256: string | null, errors: string[]): EnvelopeSet => ({ path: ENVELOPE_FILE_PATH, status, file_sha256, errors, byId: new Map() });
  const abs = join(root, ...ENVELOPE_FILE_PATH.split("/"));
  let st;
  try { st = lstatSync(abs); } catch (e) { logSwallowed("envelopes.empty_failed", e, {}, "INFO"); return empty("ABSENT", null, []); }
  if (st.isSymbolicLink() || !st.isFile()) return empty("BLOCKED", null, [`${ENVELOPE_FILE_PATH} is not a regular file (symlinks are never followed)`]);
  if (st.size > MAX_BYTES) return empty("BLOCKED", null, [`${ENVELOPE_FILE_PATH} is ${st.size} bytes; the limit is ${MAX_BYTES}`]);
  let bytes: Buffer;
  try { bytes = readFileSync(abs); } catch (e) { logSwallowed("envelopes.empty_failed", e, {}, "INFO");  return empty("BLOCKED", null, [`${ENVELOPE_FILE_PATH} cannot be read: ${(e as Error).message}`]); }
  const sha = sha256Hex(bytes);
  if (bound.get(ENVELOPE_FILE_PATH) !== sha)
    return empty("UNBOUND", sha, [`${ENVELOPE_FILE_PATH} is not part of the bound subject, or changed after binding; a declaration that is not bound is not used`]);
  const resolve = (path: string, pointer: string | null): string | null => {
    if (!bound.has(path)) return `${path} is not a bound file`;
    if (pointer === null) return null;
    try { return pointerExists(readFileSync(join(root, ...path.split("/")), "utf8"), pointer); } catch (e) { logSwallowed("envelopes.resolve_failed", e);  return `${path} cannot be read: ${(e as Error).message}`; }
  };
  const load = loadEnvelopes(bytes.toString("utf8"), defaultPolicy(), resolve);
  if (load.status === "BLOCKED") return empty("BLOCKED", sha, load.errors.slice(0, 20).map((e) => `${e.code}${e.declaration_id ? ` ${e.declaration_id}` : ""}: ${e.message}`));
  return { path: ENVELOPE_FILE_PATH, status: load.status, file_sha256: sha, errors: [], byId: new Map(load.effective.map((d) => [d.declaration_id, view(d)])) };
}
