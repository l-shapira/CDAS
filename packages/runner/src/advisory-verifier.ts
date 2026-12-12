/**
 * CDAS dual-tier advisory verification (user decisions 2026-10-21; replaces a stub that queried nothing).
 *
 * - Tier 1 (front line): OSV (api.osv.dev), which aggregates GitHub advisories (GHSA) and ecosystem databases (Go, PyPI,
 *   Maven, crates.io, ...). Each subject is queried by its exact package identity and version; OSV does the range matching.
 * - Tier 2 (baseline): NIST NVD CVE API 2.0 (services.nvd.nist.gov; the 1.1 JSON feeds are retired). Each subject with an NVD
 *   CPE product is queried with virtualMatchString=<cpe>:<version>, and every returned configuration is re-evaluated here:
 *   only a `vulnerable` match on the subject's own vendor:product whose version (or range) covers the subject counts, so a CVE
 *   in another product that merely runs on the subject is not attributed to it. A subject the catalog records as having no NVD
 *   product is re-checked against the CPE dictionary each time; if NVD gains such a product the result is INCONCLUSIVE until
 *   the catalog maps it.
 *
 * The lookups are CDAS-side, automatic on every review (no approval step), read-only, and limited to the two hosts above; no
 * reviewed-repository code or data is sent, only package names, versions and CPE names. The optional NVD_API_KEY environment
 * variable raises NVD's rate limit; it is sent only as NVD's `apiKey` header and is never logged, stored or put in a receipt.
 * Advisory responses are fetched afresh for every review and are never persisted or reused across reviews.
 *
 * Fail closed: data that cannot be fetched, is older than the maximum age, or does not have the expected shape yields
 * ADVISORY_DATA_STALE; an advisory whose severity cannot be established, a subject neither tier covers, or an unevaluable
 * version range yields INCONCLUSIVE. Neither is ever reported as VERIFIED. A finding at or above the blocking threshold
 * (default HIGH) yields TOOLCHAIN_COMPROMISED.
 */

import { createHash } from "node:crypto";
import { request } from "node:https";
import { hashJson, systemClock, type Clock, logSwallowed } from "@cdas/core";
import { checkUrl } from "./python-acquire.js";
import { resolveNvdKey } from "./nvd-key.js";
import type { DeterminationLoad, VerifiedDetermination } from "./advisory-determination.js";

export const ADVISORY_CHECK_SCHEMA = "cdas.advisory_check.v1";
export const OSV_HOST = "api.osv.dev";
export const NVD_HOST = "services.nvd.nist.gov";
export const ADVISORY_HOSTS: readonly string[] = [OSV_HOST, NVD_HOST];
export const ADVISORY_MAX_AGE_HOURS = 24;
const NVD_PAGE = 2000;
const MAX_PAGES = 50;
const MAX_BODY = 64 * 1024 * 1024;

export type AdvisorySeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
const RANK: Record<AdvisorySeverity, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const SEVERITIES: readonly AdvisorySeverity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

/** Every severity at or above `threshold` (a MEDIUM threshold blocks MEDIUM, HIGH and CRITICAL). */
export function severitiesAtOrAbove(threshold: AdvisorySeverity): AdvisorySeverity[] {
  return SEVERITIES.filter((s) => RANK[s] >= RANK[threshold]);
}

export interface OsvIdentity { ecosystem: string; name: string }
/** `cpe` is "cpe:2.3:<part>:<vendor>:<product>"; `absentProduct` records that NVD had no CPE product of that name. */
export type NvdIdentity = { cpe: string } | { absentProduct: string };
/** `sha256` is the subject binary's digest; a NOT_AFFECTED determination can only apply when it is given and matches. */
export interface AdvisorySubject { id: string; version: string; osv?: OsvIdentity | undefined; nvd?: NvdIdentity | undefined; sha256?: string | undefined }

export interface AdvisoryRequest { method: "GET" | "POST"; url: string; body?: string | undefined; headers: Record<string, string> }
export interface AdvisoryResponse { status: number; body: string }
export type AdvisoryTransport = (req: AdvisoryRequest, timeoutMs: number) => Promise<AdvisoryResponse>;

export interface AdvisoryVerifierOptions {
  /** Retained for call compatibility; advisory data is never read from or written to this path. */
  cacheRoot: string;
  clock?: Clock | undefined;
  /** Never contact the network. With no response cache, covered subjects become UNAVAILABLE. */
  offline?: boolean | undefined;
  maxAgeHours?: number | undefined;
  blockingThreshold?: AdvisorySeverity | undefined;
  transport?: AdvisoryTransport | undefined;
  /** Defaults to process.env.NVD_API_KEY. */
  nvdApiKey?: string | undefined;
  sleep?: ((ms: number) => Promise<void>) | undefined;
  timeoutMs?: number | undefined;
  /** Reviewed determinations (loadDeterminations): shipped with CDAS or confirmed by the user; none when omitted. */
  determinations?: DeterminationLoad | undefined;
}

export type TierState = "CHECKED" | "NO_NVD_PRODUCT" | "NOT_COVERED" | "INCONCLUSIVE" | "STALE" | "UNAVAILABLE" | "MALFORMED";
export interface ResponseRecord { url: string; fetched_at: string; from_cache: boolean; data_sha256: string }
export interface SubjectTier { state: TierState; reasons: string[] }
export interface SubjectReport { id: string; version: string; osv: SubjectTier; nvd: SubjectTier }

export interface AdvisoryFinding {
  subject: string;
  version: string;
  /** The CVE id when one is known, otherwise the first advisory id. */
  id: string;
  aliases: string[];
  /** The records that matched this exact version (OSV query results, applicable NVD CVEs); aliases were only looked up. */
  matched_by: string[];
  severity: AdvisorySeverity | "UNKNOWN";
  severity_source: string;
  sources: ("OSV" | "NIST_NVD")[];
  summary: string;
  blocking: boolean;
  /** Set when a verified NOT_AFFECTED determination matched this finding exactly; the finding is then not blocking. */
  determination: { id: string; status: "NOT_AFFECTED"; signer: string; expires_at: string; file_sha256: string } | null;
}

export interface TierSummary {
  status: "CURRENT" | "OUT_OF_DATE" | "UNAVAILABLE" | "MALFORMED";
  oldestDataAt: string | null;
  /** hashJson of every response used (url + body SHA-256). */
  dataDigest: string;
  responses: ResponseRecord[];
}

export interface AdvisoryCheckResult {
  schema: typeof ADVISORY_CHECK_SCHEMA;
  checkedAt: string;
  maxAgeHours: number;
  blockingThreshold: AdvisorySeverity;
  hosts: readonly string[];
  tier1_frontline_provider: TierSummary & { source: "OSV" };
  tier2_secondary_nist: TierSummary & { source: "NIST_NVD" };
  subjects: SubjectReport[];
  findings: AdvisoryFinding[];
  /** Determinations that were applied, and those that were loaded but not verified. */
  determinations: { applied: string[]; rejected: { file: string; reasons: string[] }[] };
  summary: "VERIFIED" | "TOOLCHAIN_COMPROMISED" | "ADVISORY_DATA_STALE" | "INCONCLUSIVE";
  reasons: string[];
  receiptHash: string;
}

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

/** Node https with no redirect following and a body cap; any status other than 200 is returned to the caller. */
export const httpsAdvisoryTransport: AdvisoryTransport = (req, timeoutMs) =>
  new Promise((resolve, reject) => {
    const r = request(req.url, { method: req.method, headers: { "accept-encoding": "identity", ...req.headers }, signal: AbortSignal.timeout(timeoutMs) }, (res) => {
      const parts: Buffer[] = [];
      let n = 0;
      res.on("data", (c: Buffer) => {
        n += c.length;
        if (n > MAX_BODY) { res.destroy(new Error(`response is larger than ${MAX_BODY} bytes`)); return; }
        parts.push(c);
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(parts).toString("utf8") }));
      res.on("error", reject);
    });
    r.on("error", reject);
    if (req.body !== undefined) r.write(req.body);
    r.end();
  });

type Fetched = { ok: true; data: unknown; record: ResponseRecord } | { ok: false; state: "STALE" | "UNAVAILABLE" | "MALFORMED"; reason: string };

class Fetcher {
  readonly responses: ResponseRecord[] = [];
  private nvdRequests = 0;
  constructor(private readonly o: {
    timeoutMs: number; now: Date; offline: boolean; transport: AdvisoryTransport; apiKey: string | undefined; sleep: (ms: number) => Promise<void>;
  }) {}

  async json(method: "GET" | "POST", url: string, body: string | undefined, validate: (d: unknown) => string | null): Promise<Fetched> {
    const checked = checkUrl(url, undefined, ADVISORY_HOSTS);
    if (!checked.ok) return { ok: false, state: "UNAVAILABLE", reason: checked.reason };
    if (this.o.offline) return { ok: false, state: "UNAVAILABLE", reason: `offline: advisory response caching is disabled; no live request was made to ${checked.url.href}` };
    const isNvd = checked.url.hostname === NVD_HOST;
    const headers: Record<string, string> = { accept: "application/json", "user-agent": "cdas-advisory-verifier" };
    if (body !== undefined) headers["content-type"] = "application/json";
    if (isNvd && this.o.apiKey !== undefined) headers.apiKey = this.o.apiKey;
    let last = "";
    for (let attempt = 0; attempt < 3; attempt++) {
      if (isNvd) await this.paceNvd();
      let res: AdvisoryResponse;
      try { res = await this.o.transport({ method, url: checked.url.href, body, headers }, this.o.timeoutMs); } catch (e) { logSwallowed("advisory_verifier.stale_or_failed", e);
        last = `request to ${checked.url.href} failed: ${(e as Error).message}`;
        continue;
      }
      if (res.status === 200) {
        const parsed = parse(res.body, validate);
        if (!parsed.ok) return { ok: false, state: "MALFORMED", reason: `${checked.url.href}: ${parsed.reason}` };
        return this.use({ url: checked.url.href, fetched_at: this.o.now.toISOString(), from_cache: false, data_sha256: sha(res.body) }, parsed.data);
      }
      last = `${checked.url.href} answered HTTP ${res.status}`;
      // NVD signals rate limiting with 403/429 and overload with 503; anything else will not improve on retry.
      if (![403, 429, 500, 502, 503, 504].includes(res.status)) break;
      await this.o.sleep(6000 * (attempt + 1));
    }
    return { ok: false, state: "UNAVAILABLE", reason: last };
  }

  private use(record: ResponseRecord, data: unknown): Fetched {
    this.responses.push(record);
    return { ok: true, data, record };
  }

  private async paceNvd(): Promise<void> {
    // NVD: 5 requests per rolling 30 s without a key, 50 with one.
    // A fixed gap before every live request after the first keeps within either limit.
    if (this.nvdRequests++ > 0) await this.o.sleep(this.o.apiKey === undefined ? 6500 : 700);
  }

}

function parse(text: string, validate: (d: unknown) => string | null): { ok: true; data: unknown } | { ok: false; reason: string } {
  let d: unknown;
  try { d = JSON.parse(text); } catch (e) { logSwallowed("advisory_verifier.parse_failed", e, {}, "INFO");  return { ok: false, reason: "response is not JSON" }; }
  const bad = validate(d);
  return bad === null ? { ok: true, data: d } : { ok: false, reason: `unexpected response shape: ${bad}` };
}

const validOsvQuery = (d: unknown): string | null => {
  if (typeof d !== "object" || d === null || Array.isArray(d)) return "not an object";
  const j = d as Json;
  if (j.vulns !== undefined && !Array.isArray(j.vulns)) return "'vulns' is not an array";
  if (arr(j.vulns).some((v) => str(obj(v).id) === null)) return "a vulnerability has no id";
  if (j.next_page_token !== undefined && str(j.next_page_token) === null) return "'next_page_token' is not a string";
  return null;
};
const validOsvVuln = (d: unknown): string | null => (str(obj(d).id) === null ? "no 'id'" : null);
const validNvd = (key: "vulnerabilities" | "products") => (d: unknown): string | null => {
  const j = obj(d);
  if (typeof j.totalResults !== "number" || typeof j.startIndex !== "number") return "'totalResults'/'startIndex' missing";
  if (!Array.isArray(j[key])) return `'${key}' is not an array`;
  if (key === "vulnerabilities" && arr(j[key]).some((v) => str(obj(obj(v).cve).id) === null)) return "a CVE has no id";
  return null;
};

// ---- severity -------------------------------------------------------------------------------------------------------

function rating(score: number): AdvisorySeverity {
  // A 0.0 score has no CVSS rating above NONE; it is reported as LOW rather than dropped.
  return score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : "LOW";
}

/** CVSS v3.0/v3.1 base score from a vector string; null if the vector is not a complete v3 base vector. */
export function cvss3BaseScore(vector: string): number | null {
  const parts = vector.split("/");
  if (!/^CVSS:3\.[01]$/.test(parts[0] ?? "")) return null;
  const m = new Map(parts.slice(1).map((p) => p.split(":") as [string, string]));
  const W: Record<string, Record<string, number>> = {
    AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 },
    C: { H: 0.56, L: 0.22, N: 0 }, I: { H: 0.56, L: 0.22, N: 0 }, A: { H: 0.56, L: 0.22, N: 0 },
  };
  const s = m.get("S");
  if (s !== "U" && s !== "C") return null;
  const PR: Record<string, number> = s === "C" ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 };
  const v = (k: string): number | undefined => W[k]?.[m.get(k) ?? ""];
  const [av, ac, ui, c, i, a, pr] = [v("AV"), v("AC"), v("UI"), v("C"), v("I"), v("A"), PR[m.get("PR") ?? ""]];
  if ([av, ac, ui, c, i, a, pr].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = s === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const expl = 8.22 * av! * ac! * pr! * ui!;
  const raw = Math.min(s === "U" ? impact + expl : 1.08 * (impact + expl), 10);
  const n = Math.round(raw * 100000);
  return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10;
}

function osvSeverity(v: Json): { severity: AdvisorySeverity; source: string } | null {
  const ds = str(obj(v.database_specific).severity)?.toUpperCase();
  if (ds !== undefined) {
    const mapped = ds === "MODERATE" ? "MEDIUM" : ds;
    if (mapped in RANK) return { severity: mapped as AdvisorySeverity, source: `${String(v.id)} database_specific.severity` };
  }
  for (const s of arr(v.severity).map(obj)) {
    const score = str(s.type)?.startsWith("CVSS_V3") === true ? cvss3BaseScore(str(s.score) ?? "") : null;
    if (score !== null) return { severity: rating(score), source: `${String(v.id)} ${String(s.score)} = ${score}` };
  }
  return null;
}

function nvdSeverity(cve: Json): { severity: AdvisorySeverity; source: string } | null {
  // NVD's own (Primary) assessment first, newest CVSS version first; a CNA (Secondary) score only when NVD has none.
  const metrics = obj(cve.metrics);
  for (const type of ["Primary", "Secondary"]) {
    for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
      const pick = arr(metrics[key]).map(obj).find((x) => x.type === type);
      if (pick === undefined) continue;
      const sev = (str(obj(pick.cvssData).baseSeverity) ?? str(pick.baseSeverity))?.toUpperCase();
      if (sev === "NONE") return { severity: "LOW", source: `${String(cve.id)} ${key} ${type} NONE` };
      if (sev !== undefined && sev in RANK) return { severity: sev as AdvisorySeverity, source: `${String(cve.id)} ${key} ${type}` };
    }
  }
  return null;
}

// ---- NVD configuration evaluation ------------------------------------------------------------------------------------

/** Dotted numeric versions only (a leading "v" is ignored); null when a component is not numeric. */
export function compareVersions(a: string, b: string): number | null {
  const p = (s: string): number[] | null => {
    const xs = s.replace(/^v/i, "").split(".");
    return xs.every((x) => /^\d+$/.test(x)) ? xs.map(Number) : null;
  };
  const [x, y] = [p(a), p(b)];
  if (x === null || y === null) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  return 0;
}

type Match = "YES" | "NO" | "UNKNOWN";

function matchesCpe(m: Json, vendorProduct: string, version: string): Match {
  if (m.vulnerable !== true) return "NO";
  const crit = (str(m.criteria) ?? "").split(":");
  if (crit.slice(2, 5).join(":") !== vendorProduct) return "NO";
  const cv = crit[5] ?? "*";
  const update = crit[6] ?? "*";
  if (update !== "*" && update !== "-") return "NO"; // pre-release / update-specific entries never cover a final release
  if (cv !== "*" && cv !== "-") {
    const c = compareVersions(version, cv);
    return c === null ? (cv === version ? "YES" : "UNKNOWN") : c === 0 ? "YES" : "NO";
  }
  const bounds: [string, (c: number) => boolean][] = [
    ["versionStartIncluding", (c) => c >= 0], ["versionStartExcluding", (c) => c > 0],
    ["versionEndIncluding", (c) => c <= 0], ["versionEndExcluding", (c) => c < 0],
  ];
  for (const [k, ok] of bounds) {
    const b = str(m[k]);
    if (b === null) continue;
    const c = compareVersions(version, b);
    if (c === null) return "UNKNOWN";
    if (!ok(c)) return "NO";
  }
  return "YES";
}

/** Does any configuration list the subject itself as vulnerable? Negated nodes cannot be evaluated here. */
function cveApplies(cve: Json, vendorProduct: string, version: string): Match {
  let unknown = false;
  for (const node of arr(cve.configurations).flatMap((c) => arr(obj(c).nodes)).map(obj)) {
    for (const m of arr(node.cpeMatch).map(obj)) {
      const r = matchesCpe(m, vendorProduct, version);
      if (r === "YES" && node.negate === true) unknown = true;
      else if (r === "YES") return "YES";
      else if (r === "UNKNOWN") unknown = true;
    }
  }
  return unknown ? "UNKNOWN" : "NO";
}

// ---- verification ----------------------------------------------------------------------------------------------------

interface Raw { ids: Set<string>; matched: Set<string>; osvRecords: Map<string, { modified: string; sha256: string }>; severity: { severity: AdvisorySeverity; source: string } | null; sources: Set<"OSV" | "NIST_NVD">; summary: string }

/**
 * The verified determination that covers this finding exactly, or null. It must name this subject (id, version and binary
 * SHA-256), an advisory id of this finding whose OSV record (modified time and record hash) is unchanged, and that record must be
 * the only match: a finding that NVD or another advisory also matched is not covered. A determination that names this
 * subject and advisory but fails any other check is reported in `reasons`, never ignored silently.
 */
function matchDetermination(s: AdvisorySubject, raw: Raw, verified: readonly VerifiedDetermination[], reasons: string[]): VerifiedDetermination | null {
  for (const v of verified) {
    const d = v.determination;
    if (d.subject.id !== s.id || !raw.ids.has(d.advisory.id)) continue;
    const why: string[] = [];
    if (d.subject.version !== s.version) why.push(`it is for version ${d.subject.version}, not ${s.version}`);
    if (s.sha256 === undefined) why.push("the subject's binary SHA-256 is not known here");
    else if (d.subject.sha256 !== s.sha256) why.push(`it is for binary ${d.subject.sha256}, not ${s.sha256}`);
    const rec = raw.osvRecords.get(d.advisory.id);
    if (rec === undefined) why.push(`OSV did not return ${d.advisory.id} itself`);
    else {
      if (rec.modified !== d.advisory.record_modified) why.push(`the OSV record changed (modified ${rec.modified}, determination ${d.advisory.record_modified})`);
      if (rec.sha256 !== d.advisory.record_sha256) why.push("the OSV record's content changed");
    }
    const others = [...raw.matched].filter((m) => m !== d.advisory.id);
    if (others.length > 0 || raw.sources.has("NIST_NVD")) why.push(`the finding was also matched by ${[...others, ...(raw.sources.has("NIST_NVD") ? ["NIST NVD"] : [])].join(", ")}`);
    if (why.length === 0) return v;
    reasons.push(`${s.id}@${s.version}: determination ${d.determination_id} does not apply to ${d.advisory.id}: ${why.join("; ")}`);
  }
  return null;
}

const tierOf = (states: TierState[]): TierSummary["status"] =>
  states.includes("MALFORMED") ? "MALFORMED" : states.includes("UNAVAILABLE") ? "UNAVAILABLE" : states.includes("STALE") ? "OUT_OF_DATE" : "CURRENT";

export async function verifyAdvisoriesAndToolchain(subjects: readonly AdvisorySubject[], options: AdvisoryVerifierOptions): Promise<AdvisoryCheckResult> {
  const clock = options.clock ?? systemClock;
  const checkedAt = clock.nowIso();
  const maxAgeHours = options.maxAgeHours ?? ADVISORY_MAX_AGE_HOURS;
  const threshold = options.blockingThreshold ?? "HIGH";
  const nvdKey = resolveNvdKey(options.nvdApiKey);
  const apiKey = nvdKey.key;
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const mk = (): Fetcher => new Fetcher({
    timeoutMs: options.timeoutMs ?? 30_000, now: new Date(checkedAt),
    offline: options.offline === true, transport: options.transport ?? httpsAdvisoryTransport, apiKey, sleep,
  });
  const osvF = mk();
  const nvdF = mk();
  const reasons: string[] = [];
  const reports: SubjectReport[] = [];
  const findings: AdvisoryFinding[] = [];
  const verified = options.determinations?.verified ?? [];
  const applied = new Set<string>();

  if (subjects.length === 0) reasons.push("no subjects were given, so nothing was verified");
  for (const s of subjects) {
    const tag = `${s.id}@${s.version}`;
    const osv: SubjectTier = { state: "NOT_COVERED", reasons: [] };
    const nvd: SubjectTier = { state: "NOT_COVERED", reasons: [] };
    const raws: Raw[] = [];
    const add = (ids: string[], severity: Raw["severity"], source: "OSV" | "NIST_NVD", summary: string): void => {
      const hit = raws.find((r) => ids.some((i) => r.ids.has(i)));
      if (hit === undefined) { raws.push({ ids: new Set(ids), matched: new Set([ids[0]!]), osvRecords: new Map(), severity, sources: new Set([source]), summary }); return; }
      ids.forEach((i) => hit.ids.add(i));
      hit.matched.add(ids[0]!);
      hit.sources.add(source);
      if (severity !== null && (hit.severity === null || RANK[severity.severity] > RANK[hit.severity.severity])) hit.severity = severity;
      if (hit.summary === "") hit.summary = summary;
    };

    // Tier 1: OSV, paged by next_page_token.
    if (s.osv !== undefined) {
      osv.state = "CHECKED";
      let token: string | undefined;
      for (let page = 0; ; page++) {
        if (page >= MAX_PAGES) { osv.state = "INCONCLUSIVE"; osv.reasons.push(`${tag}: OSV returned more than ${MAX_PAGES} pages`); break; }
        const body = JSON.stringify({ package: { ecosystem: s.osv.ecosystem, name: s.osv.name }, version: s.version, ...(token === undefined ? {} : { page_token: token }) });
        const r = await osvF.json("POST", `https://${OSV_HOST}/v1/query`, body, validOsvQuery);
        if (!r.ok) { osv.state = r.state; osv.reasons.push(`${tag}: ${r.reason}`); break; }
        const j = obj(r.data);
        for (const v of arr(j.vulns).map(obj)) {
          if (str(v.withdrawn) !== null) continue;
          const ids = [String(v.id), ...arr(v.aliases).map(String)];
          add(ids, osvSeverity(v), "OSV", str(v.summary) ?? str(v.details)?.slice(0, 200) ?? "");
          raws.find((x) => x.ids.has(ids[0]!))!.osvRecords.set(ids[0]!, { modified: str(v.modified) ?? "", sha256: hashJson(v) });
        }
        token = str(j.next_page_token) ?? undefined;
        if (token === undefined) break;
      }
      // Advisories OSV returned without a usable severity: fetch a GHSA alias from OSV.
      if (osv.state === "CHECKED") {
        for (const raw of raws.filter((x) => x.severity === null)) {
          for (const g of [...raw.ids].filter((i) => i.startsWith("GHSA-"))) {
            const r = await osvF.json("GET", `https://${OSV_HOST}/v1/vulns/${encodeURIComponent(g)}`, undefined, validOsvVuln);
            if (!r.ok) { osv.state = r.state; osv.reasons.push(`${tag}: ${r.reason}`); break; }
            raw.severity = osvSeverity(obj(r.data));
            if (raw.severity !== null) break;
          }
        }
      }
    }

    // Tier 2: NIST NVD.
    if (s.nvd !== undefined && "cpe" in s.nvd) {
      const vp = s.nvd.cpe.split(":").slice(2, 5).join(":");
      if (!/^cpe:2\.3:[aho]:[^:*]+:[^:*]+$/.test(s.nvd.cpe)) { nvd.state = "INCONCLUSIVE"; nvd.reasons.push(`${tag}: '${s.nvd.cpe}' is not cpe:2.3:<part>:<vendor>:<product>`); }
      else {
        nvd.state = "CHECKED";
        let excluded = 0;
        for (let start = 0, page = 0; ; page++) {
          if (page >= MAX_PAGES) { nvd.state = "INCONCLUSIVE"; nvd.reasons.push(`${tag}: NVD returned more than ${MAX_PAGES} pages`); break; }
          const url = `https://${NVD_HOST}/rest/json/cves/2.0?virtualMatchString=${encodeURIComponent(`${s.nvd.cpe}:${s.version.replace(/^v/i, "")}`)}&resultsPerPage=${NVD_PAGE}&startIndex=${start}`;
          const r = await nvdF.json("GET", url, undefined, validNvd("vulnerabilities"));
          if (!r.ok) { nvd.state = r.state; nvd.reasons.push(`${tag}: ${r.reason}`); break; }
          const j = obj(r.data);
          for (const cve of arr(j.vulnerabilities).map((v) => obj(obj(v).cve))) {
            if (cve.vulnStatus === "Rejected") continue;
            const applies = cveApplies(cve, vp, s.version.replace(/^v/i, ""));
            if (applies === "NO") { excluded++; continue; }
            if (applies === "UNKNOWN") { nvd.state = "INCONCLUSIVE"; nvd.reasons.push(`${tag}: ${String(cve.id)} has a version range or negated configuration CDAS cannot evaluate`); continue; }
            const en = arr(cve.descriptions).map(obj).find((d) => d.lang === "en");
            add([String(cve.id)], nvdSeverity(cve), "NIST_NVD", (str(en?.value) ?? "").slice(0, 200));
          }
          const got = arr(j.vulnerabilities).length;
          start += got;
          if (got === 0 || start >= Number(j.totalResults)) break;
        }
        if (excluded > 0) nvd.reasons.push(`${tag}: ${excluded} CVE(s) matched only as a platform or another product's configuration and do not apply`);
      }
    } else if (s.nvd !== undefined) {
      const product = s.nvd.absentProduct;
      const url = `https://${NVD_HOST}/rest/json/cpes/2.0?cpeMatchString=${encodeURIComponent(`cpe:2.3:a:*:${product}`)}&resultsPerPage=5`;
      const r = await nvdF.json("GET", url, undefined, validNvd("products"));
      if (!r.ok) { nvd.state = r.state; nvd.reasons.push(`${tag}: ${r.reason}`); }
      else if (Number(obj(r.data).totalResults) === 0) { nvd.state = "NO_NVD_PRODUCT"; nvd.reasons.push(`${tag}: NVD has no CPE product named '${product}'`); }
      else {
        const names = arr(obj(r.data).products).map((p) => String(obj(obj(p).cpe).cpeName)).slice(0, 3);
        nvd.state = "INCONCLUSIVE";
        nvd.reasons.push(`${tag}: NVD now lists CPE product(s) for '${product}' (${names.join(", ")}); the catalog must map this subject to its CPE`);
      }
    }

    // CVE aliases still without severity: NVD by id.
    if (nvd.state !== "STALE" && nvd.state !== "UNAVAILABLE" && nvd.state !== "MALFORMED") {
      for (const raw of raws.filter((x) => x.severity === null)) {
        for (const c of [...raw.ids].filter((i) => /^CVE-\d{4}-\d+$/.test(i))) {
          const r = await nvdF.json("GET", `https://${NVD_HOST}/rest/json/cves/2.0?cveId=${c}`, undefined, validNvd("vulnerabilities"));
          if (!r.ok) { nvd.state = r.state; nvd.reasons.push(`${tag}: ${r.reason}`); break; }
          const cve = obj(obj(arr(obj(r.data).vulnerabilities)[0]).cve);
          raw.severity = nvdSeverity(cve);
          if (raw.severity !== null) break;
        }
      }
    }

    if (s.osv === undefined && (s.nvd === undefined || !("cpe" in s.nvd))) reasons.push(`${tag}: no advisory source covers this subject (no OSV package and no NVD CPE)`);
    for (const raw of raws) {
      const ids = [...raw.ids].sort();
      const id = ids.find((i) => i.startsWith("CVE-")) ?? ids[0]!;
      const det = matchDetermination(s, raw, verified, reasons);
      if (det !== null) applied.add(det.determination.determination_id);
      findings.push({
        subject: s.id, version: s.version, id, aliases: ids.filter((i) => i !== id), matched_by: [...raw.matched].sort(),
        severity: raw.severity?.severity ?? "UNKNOWN", severity_source: raw.severity?.source ?? "no CVSS rating or severity was published",
        sources: [...raw.sources].sort(), summary: raw.summary,
        blocking: det === null && raw.severity !== null && RANK[raw.severity.severity] >= RANK[threshold],
        determination: det === null ? null : { id: det.determination.determination_id, status: "NOT_AFFECTED", signer: det.determination.signer_principal,
          expires_at: det.determination.expires_at, file_sha256: det.file_sha256 },
      });
    }
    reports.push({ id: s.id, version: s.version, osv, nvd });
  }

  const tier = (f: Fetcher, states: TierState[]): TierSummary => {
    const responses = [...f.responses].sort((a, b) => a.url.localeCompare(b.url));
    const oldest = responses.map((r) => r.fetched_at).sort()[0] ?? null;
    return { status: tierOf(states), oldestDataAt: oldest, dataDigest: hashJson(responses.map((r) => [r.url, r.data_sha256])), responses };
  };
  const t1 = tier(osvF, reports.map((r) => r.osv.state));
  const t2 = tier(nvdF, reports.map((r) => r.nvd.state));
  for (const r of reports) reasons.push(...r.osv.reasons, ...r.nvd.reasons);
  const blocking = findings.filter((f) => f.blocking);
  const unknown = findings.filter((f) => f.severity === "UNKNOWN" && f.determination === null);
  for (const f of findings.filter((x) => x.determination !== null)) reasons.push(`${f.subject}@${f.version}: ${f.id} is NOT_AFFECTED by the reviewed determination ${f.determination!.id} (reviewed by ${f.determination!.signer}, expires ${f.determination!.expires_at})`);
  for (const r of options.determinations?.rejected ?? []) reasons.push(`determination ${r.file} was not accepted: ${r.reasons.join("; ")}`);
  for (const f of blocking) reasons.push(`${f.subject}@${f.version}: ${f.id} is ${f.severity} (at or above the ${threshold} threshold; ${f.severity_source})`);
  for (const f of unknown) reasons.push(`${f.subject}@${f.version}: ${f.id} has no established severity`);
  const inconclusive = subjects.length === 0 || unknown.length > 0 || reports.some((r) => r.osv.state === "INCONCLUSIVE" || r.nvd.state === "INCONCLUSIVE" || (r.osv.state === "NOT_COVERED" && (r.nvd.state === "NOT_COVERED" || r.nvd.state === "NO_NVD_PRODUCT")));

  const result: AdvisoryCheckResult = {
    schema: ADVISORY_CHECK_SCHEMA, checkedAt, maxAgeHours, blockingThreshold: threshold, hosts: ADVISORY_HOSTS,
    tier1_frontline_provider: { source: "OSV", ...t1 },
    tier2_secondary_nist: { source: "NIST_NVD", ...t2 },
    subjects: reports,
    findings: findings.sort((a, b) => `${a.subject} ${a.id}`.localeCompare(`${b.subject} ${b.id}`)),
    determinations: { applied: [...applied].sort(), rejected: options.determinations?.rejected ?? [] },
    summary: blocking.length > 0 ? "TOOLCHAIN_COMPROMISED"
      : t1.status !== "CURRENT" || t2.status !== "CURRENT" ? "ADVISORY_DATA_STALE"
      : inconclusive ? "INCONCLUSIVE"
      : "VERIFIED",
    reasons,
    receiptHash: "",
  };
  result.receiptHash = computeAdvisoryReceiptHash(result);
  return result;
}

export function computeAdvisoryReceiptHash(r: AdvisoryCheckResult): string {
  const { checkedAt: _ca, receiptHash: _rh, ...body } = r;
  return hashJson(body);
}

/** Recomputes the receipt hash; false means the result was altered after it was produced. */
export function advisoryResultIntact(r: AdvisoryCheckResult): boolean {
  return r.schema === ADVISORY_CHECK_SCHEMA && r.receiptHash === computeAdvisoryReceiptHash(r);
}
