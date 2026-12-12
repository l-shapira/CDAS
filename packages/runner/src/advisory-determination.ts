import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { systemClock, type Clock, logSwallowed } from "@cdas/core";

/**
 * Reviewed NOT_AFFECTED determinations for advisory findings against CDAS's own toolchain (first use: trivy 0.76.0 vs GO-2026-4919,
 * whose open-ended range contradicts the vendor and NVD, see docs/evidence/trivy-CVE-2026-33634-provenance.md).
 *
 * Determinations come only from packages/runner/determinations/<id>.json: reviewed by the CDAS maintainer and released with
 * CDAS; no user is asked about them. No signature or hardware key is involved.
 *
 * A determination applies to exactly one finding: the advisory id, the OSV record's `modified` time and the SHA-256 of that
 * record as OSV returned it, the subject id, version and binary SHA-256, and the hashes of the evidence files must all match,
 * and it must be within its validity (at most one year). Anything else leaves the
 * finding blocking, with the reason reported. The finding stays in the result, marked NOT_AFFECTED with the determination's digest.
 */

export const ADVISORY_DETERMINATION_SCHEMA = "cdas.advisory_determination.v1";
export const DETERMINATION_MAX_DAYS = 30;

export interface AdvisoryDetermination {
  schema: typeof ADVISORY_DETERMINATION_SCHEMA;
  determination_id: string;
  status: "NOT_AFFECTED";
  advisory: { id: string; source: "OSV"; record_modified: string; record_sha256: string };
  subject: { id: string; version: string; sha256: string };
  evidence: { path: string; sha256: string }[];
  justification: string;
  signer_principal: string;
  created_at: string;
  expires_at: string;
}

export interface VerifiedDetermination {
  determination: AdvisoryDetermination;
  /** SHIPPED: reviewed by the CDAS maintainer and released with CDAS. */
  origin: "SHIPPED";
  /** SHA-256 of the exact determination file bytes. */
  file_sha256: string;
}

export interface DeterminationLoad {
  verified: VerifiedDetermination[];
  rejected: { file: string; reasons: string[] }[];
}

const sha256 = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");

const HEX64 = /^[0-9a-f]{64}$/;
const ISO = (s: unknown): s is string => typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(s) && !Number.isNaN(Date.parse(s));

/** Shape and validity checks; returns the problems (empty = valid now). */
export interface CheckOptions {
  /** Longest validity in days. Default DETERMINATION_MAX_DAYS. */
  maxDays?: number | undefined;
  /** A shipped determination is not rejected because this computer's clock is behind its creation date. */
  allowFutureCreated?: boolean | undefined;
  /** When set, evidence paths are relative to this folder (and may not leave it). */
  evidenceBase?: string | undefined;
}

export function checkDetermination(d: unknown, now: Date, opts: CheckOptions = {}): string[] {
  const maxDays = opts.maxDays ?? DETERMINATION_MAX_DAYS;
  const base = opts.evidenceBase;
  const evidencePath = (path: string): string | null => {
    if (base === undefined) return isAbsolute(path) ? path : null;
    if (isAbsolute(path) || path.split(/[\/]/).includes("..")) return null;
    return join(base, path);
  };
  const p: string[] = [];
  const o = (typeof d === "object" && d !== null ? d : {}) as Record<string, unknown>;
  const adv = (o.advisory ?? {}) as Record<string, unknown>;
  const sub = (o.subject ?? {}) as Record<string, unknown>;
  if (o.schema !== ADVISORY_DETERMINATION_SCHEMA) p.push(`schema is not ${ADVISORY_DETERMINATION_SCHEMA}`);
  if (typeof o.determination_id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(o.determination_id)) p.push("determination_id is missing or invalid");
  if (o.status !== "NOT_AFFECTED") p.push("status must be NOT_AFFECTED");
  if (typeof adv.id !== "string" || adv.id === "" || adv.source !== "OSV" || !ISO(adv.record_modified) || typeof adv.record_sha256 !== "string" || !HEX64.test(adv.record_sha256)) p.push("advisory must give id, source OSV, record_modified and record_sha256");
  if (typeof sub.id !== "string" || sub.id === "" || typeof sub.version !== "string" || sub.version === "" || typeof sub.sha256 !== "string" || !HEX64.test(sub.sha256)) p.push("subject must give id, version and sha256");
  const ev = Array.isArray(o.evidence) ? o.evidence as Record<string, unknown>[] : [];
  if (ev.length === 0 || ev.some((e) => typeof e?.path !== "string" || evidencePath(e.path) === null || typeof e.sha256 !== "string" || !HEX64.test(e.sha256))) p.push(base === undefined ? "evidence must list at least one absolute path with its sha256" : "evidence must list at least one file inside the determinations folder with its sha256");
  if (typeof o.justification !== "string" || o.justification.trim().length < 20) p.push("justification must be at least 20 characters");
  if (typeof o.signer_principal !== "string" || o.signer_principal === "") p.push("signer_principal is missing");
  if (!ISO(o.created_at) || !ISO(o.expires_at)) p.push("created_at and expires_at must be UTC ISO timestamps");
  else {
    const c = Date.parse(o.created_at), x = Date.parse(o.expires_at);
    if (x <= c) p.push("expires_at is not after created_at");
    if (x - c > maxDays * 86_400_000) p.push(`validity exceeds ${maxDays} days`);
    if (c > now.getTime() && opts.allowFutureCreated !== true) p.push("created_at is in the future");
    if (x <= now.getTime()) p.push(`expired at ${o.expires_at}`);
  }
  if (p.length === 0) for (const e of ev) {
    const path = evidencePath(e.path as string)!;
    if (!existsSync(path) || !statSync(path).isFile()) p.push(`evidence ${path} does not exist`);
    else if (sha256(readFileSync(path)) !== e.sha256) p.push(`evidence ${path} no longer hashes to ${e.sha256 as string}`);
  }
  return p;
}

/** Shipped determinations are re-reviewed at each CDAS release and are valid for at most one year (366 days covers a leap year). */
export const SHIPPED_DETERMINATION_MAX_DAYS = 366;

/** The folder of determinations released with CDAS (packages/runner/determinations). */
export function shippedDeterminationsDir(): string {
  return fileURLToPath(new URL("../determinations", import.meta.url));
}

/**
 * Determinations the CDAS maintainer reviewed and released with CDAS. Nobody using CDAS is asked about them. Each one still
 * applies to exactly one finding: the advisory record's modified time and hash, the subject's version and binary hash, and its
 * evidence hashes must all match, and it must be within its validity. Anything else leaves the finding blocking.
 */
export function loadShippedDeterminations(opts: { dir?: string | undefined; clock?: Clock | undefined } = {}): { verified: VerifiedDetermination[]; rejected: { file: string; reasons: string[] }[] } {
  const dir = opts.dir ?? shippedDeterminationsDir();
  const now = new Date((opts.clock ?? systemClock).nowIso());
  const out: { verified: VerifiedDetermination[]; rejected: { file: string; reasons: string[] }[] } = { verified: [], rejected: [] };
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).filter((f) => f.endsWith(".json")).sort()) {
    const file = join(dir, name);
    const bytes = readFileSync(file);
    let parsed: unknown = null;
    const reasons: string[] = [];
    try { parsed = JSON.parse(bytes.toString("utf8")); } catch (e) { logSwallowed("advisory_determination.load_shipped_determinations_failed", e, {}, "INFO");  reasons.push("not valid JSON"); }
    if (parsed !== null) reasons.push(...checkDetermination(parsed, now, { maxDays: SHIPPED_DETERMINATION_MAX_DAYS, evidenceBase: dir, allowFutureCreated: true }));
    if (`${(parsed as AdvisoryDetermination | null)?.determination_id ?? ""}.json` !== name) reasons.push("file name must be <determination_id>.json");
    if (reasons.length > 0) { out.rejected.push({ file, reasons }); continue; }
    const det = parsed as AdvisoryDetermination;
    out.verified.push({ determination: det, origin: "SHIPPED", file_sha256: sha256(bytes) });
  }
  return out;
}

/** Loads the determinations shipped with CDAS. */
export function loadDeterminations(opts: { clock?: Clock | undefined; /** null: load no shipped determinations (tests). */ shippedDir?: string | null | undefined } = {}): DeterminationLoad {
  if (opts.shippedDir === null) return { verified: [], rejected: [] };
  return loadShippedDeterminations({ clock: opts.clock, dir: opts.shippedDir });
}
