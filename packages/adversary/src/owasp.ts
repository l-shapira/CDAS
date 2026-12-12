import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { COMPANION_IMAGES, releaseHold, runCompanion, treeDigest, untarFiles, waitHoldReady, type CompanionResult, type DockerCli } from "@cdas/runner";
import { noopLogger, type Logger, logSwallowed } from "@cdas/core";
import type { AdversaryConfig } from "./config.js";
import { HOLD_READY, HOLD_RELEASE, type DriverGroupResult } from "./driver.js";

/**
 * Stage 16a: OWASP ZAP and Nuclei run live against the sandboxed target (user, 2026-11-01: "all of it needs to be there"; plan D8/D9).
 * Both run as pinned companion containers on the target container's loopback only (runner companion.ts). Neither is copied into CDAS:
 * ZAP (Apache-2.0) and Nuclei (MIT) run from their published images; the nuclei-templates (MIT) are pinned data, verified by tree digest.
 * Every alert becomes a finding with its OWASP Top 10 (2021) category and STRIDE categories, from fixed tables below. Verdicts:
 * FAIL for a reported risk with evidence; INCONCLUSIVE when the tool itself rates its confidence low or the severity unknown; INFO for
 * informational alerts (recorded, never a FAIL). A tool that did not run is NOT_PERFORMED with its reason, never a pass.
 */

export const OWASP_SCAN_SCHEMA = "cdas.owasp_scan.v1";

/** Pinned nuclei-templates (MIT, ProjectDiscovery). The commit is the pin; the stored subset is verified by its tree digest. */
export const NUCLEI_TEMPLATES = {
  repo: "projectdiscovery/nuclei-templates",
  tag: "v10.5.0",
  commit: "f8b8b8dcd70d93826c3767e1829ef8243af9f03b",
  url: "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/f8b8b8dcd70d93826c3767e1829ef8243af9f03b",
  license: "MIT",
  /** Kept: every HTTP template except those that only query third-party services (useless without a network). */
  keep: (rel: string): boolean => rel === "LICENSE.md" || (rel.startsWith("http/") && rel.endsWith(".yaml") && !/^http\/(osint|credential-stuffing|token-spray)\//.test(rel)),
  tree_sha256: "2e316aee1b782a19fac5a3ecc48ae6b064fcd866777b80a749be2d70775055b9",
} as const;

export type Stride = "S" | "T" | "R" | "I" | "D" | "E";
export const STRIDE_NAMES: Readonly<Record<Stride, string>> = {
  S: "Spoofing", T: "Tampering", R: "Repudiation", I: "Information disclosure", D: "Denial of service", E: "Elevation of privilege",
};
/** OWASP Top 10 (2021) ids and names. */
export const OWASP_TOP10: Readonly<Record<string, string>> = {
  A01: "Broken Access Control", A02: "Cryptographic Failures", A03: "Injection", A04: "Insecure Design", A05: "Security Misconfiguration",
  A06: "Vulnerable and Outdated Components", A07: "Identification and Authentication Failures", A08: "Software and Data Integrity Failures",
  A09: "Security Logging and Monitoring Failures", A10: "Server-Side Request Forgery",
};
/** STRIDE of each OWASP category when no CWE row says more (A06: a component CVE says nothing about the threat by itself). */
const OWASP_STRIDE: Readonly<Record<string, readonly Stride[]>> = {
  A01: ["E", "I"], A02: ["I", "T"], A03: ["T", "I", "E"], A04: [], A05: ["I"], A06: [], A07: ["S"], A08: ["T"], A09: ["R"], A10: ["E", "I"],
};
/** CWE -> OWASP 2021 category and STRIDE (OWASP's published CWE mapping for the common rows; STRIDE by the threat each weakness enables). */
export const CWE_MAP: Readonly<Record<number, { owasp: string; stride: readonly Stride[] }>> = {
  22: { owasp: "A01", stride: ["I", "T"] }, 23: { owasp: "A01", stride: ["I", "T"] }, 35: { owasp: "A01", stride: ["I", "T"] },
  200: { owasp: "A01", stride: ["I"] }, 201: { owasp: "A01", stride: ["I"] }, 284: { owasp: "A01", stride: ["E"] }, 285: { owasp: "A01", stride: ["E"] },
  352: { owasp: "A01", stride: ["S", "T"] }, 425: { owasp: "A01", stride: ["E", "I"] }, 538: { owasp: "A01", stride: ["I"] },
  548: { owasp: "A01", stride: ["I"] }, 552: { owasp: "A01", stride: ["I"] }, 639: { owasp: "A01", stride: ["E", "I"] }, 862: { owasp: "A01", stride: ["E"] },
  863: { owasp: "A01", stride: ["E"] }, 1275: { owasp: "A01", stride: ["S", "T"] },
  261: { owasp: "A02", stride: ["I"] }, 311: { owasp: "A02", stride: ["I"] }, 319: { owasp: "A02", stride: ["I", "T"] }, 326: { owasp: "A02", stride: ["I"] },
  327: { owasp: "A02", stride: ["I", "T"] }, 328: { owasp: "A02", stride: ["I"] }, 330: { owasp: "A02", stride: ["S"] }, 614: { owasp: "A05", stride: ["I", "S"] },
  20: { owasp: "A03", stride: ["T"] }, 74: { owasp: "A03", stride: ["T", "E"] }, 77: { owasp: "A03", stride: ["T", "E"] }, 78: { owasp: "A03", stride: ["T", "E"] },
  79: { owasp: "A03", stride: ["T", "S", "I"] }, 80: { owasp: "A03", stride: ["T", "S"] }, 89: { owasp: "A03", stride: ["T", "I", "E"] },
  90: { owasp: "A03", stride: ["T", "I", "E"] }, 91: { owasp: "A03", stride: ["T", "I"] }, 94: { owasp: "A03", stride: ["T", "E"] },
  113: { owasp: "A03", stride: ["T"] }, 643: { owasp: "A03", stride: ["T", "I"] }, 917: { owasp: "A03", stride: ["T", "E"] }, 943: { owasp: "A03", stride: ["T", "I", "E"] },
  209: { owasp: "A04", stride: ["I"] }, 256: { owasp: "A04", stride: ["I"] }, 501: { owasp: "A04", stride: ["E"] }, 522: { owasp: "A04", stride: ["I", "S"] },
  434: { owasp: "A04", stride: ["T", "E"] }, 840: { owasp: "A04", stride: ["T", "E"] },
  2: { owasp: "A05", stride: ["I"] }, 11: { owasp: "A05", stride: ["I"] }, 13: { owasp: "A05", stride: ["I"] }, 15: { owasp: "A05", stride: ["T"] },
  16: { owasp: "A05", stride: ["I"] }, 260: { owasp: "A05", stride: ["I"] }, 315: { owasp: "A05", stride: ["I"] }, 520: { owasp: "A05", stride: ["E"] },
  526: { owasp: "A05", stride: ["I"] }, 537: { owasp: "A05", stride: ["I"] }, 541: { owasp: "A05", stride: ["I"] }, 547: { owasp: "A05", stride: ["I"] },
  611: { owasp: "A05", stride: ["I", "D"] }, 776: { owasp: "A05", stride: ["D"] }, 942: { owasp: "A05", stride: ["I", "S"] }, 1004: { owasp: "A05", stride: ["I", "S"] },
  1032: { owasp: "A05", stride: ["I"] }, 1174: { owasp: "A05", stride: ["I"] },
  497: { owasp: "A01", stride: ["I"] }, 550: { owasp: "A04", stride: ["I"] }, 615: { owasp: "A05", stride: ["I"] },
  693: { owasp: "A05", stride: ["T"] }, 1021: { owasp: "A04", stride: ["T", "S"] }, 345: { owasp: "A08", stride: ["T"] },
  248: { owasp: "A04", stride: ["D"] }, 1104: { owasp: "A06", stride: [] }, 937: { owasp: "A06", stride: [] }, 1035: { owasp: "A06", stride: [] },
  255: { owasp: "A07", stride: ["S"] }, 259: { owasp: "A07", stride: ["S"] }, 287: { owasp: "A07", stride: ["S"] }, 288: { owasp: "A07", stride: ["S", "E"] },
  290: { owasp: "A07", stride: ["S"] }, 294: { owasp: "A07", stride: ["S"] }, 295: { owasp: "A07", stride: ["S", "T"] }, 297: { owasp: "A07", stride: ["S", "T"] },
  306: { owasp: "A07", stride: ["S", "E"] }, 307: { owasp: "A07", stride: ["S", "D"] }, 384: { owasp: "A07", stride: ["S"] }, 521: { owasp: "A07", stride: ["S"] },
  613: { owasp: "A07", stride: ["S"] }, 620: { owasp: "A07", stride: ["S"] }, 640: { owasp: "A07", stride: ["S"] }, 798: { owasp: "A07", stride: ["S", "E"] },
  502: { owasp: "A08", stride: ["T", "E"] }, 494: { owasp: "A08", stride: ["T"] }, 829: { owasp: "A08", stride: ["T"] }, 915: { owasp: "A08", stride: ["T", "E"] },
  117: { owasp: "A09", stride: ["R", "T"] }, 223: { owasp: "A09", stride: ["R"] }, 532: { owasp: "A09", stride: ["I"] }, 778: { owasp: "A09", stride: ["R"] },
  918: { owasp: "A10", stride: ["E", "I"] },
  400: { owasp: "A04", stride: ["D"] }, 770: { owasp: "A04", stride: ["D"] }, 1333: { owasp: "A04", stride: ["D"] }, 601: { owasp: "A01", stride: ["S"] },
};
/** Nuclei templates without a CWE: their tag decides the OWASP category (first matching tag wins, in this order). */
const TAG_OWASP: readonly [string, string][] = [
  ["default-login", "A07"], ["auth-bypass", "A07"], ["sqli", "A03"], ["xss", "A03"], ["rce", "A03"], ["ssti", "A03"], ["injection", "A03"],
  ["lfi", "A01"], ["traversal", "A01"], ["idor", "A01"], ["ssrf", "A10"], ["redirect", "A01"], ["exposure", "A05"], ["config", "A05"],
  ["misconfig", "A05"], ["panel", "A05"], ["cve", "A06"], ["eol", "A06"], ["tech", "A05"],
];

export type OwaspVerdict = "FAIL" | "INCONCLUSIVE" | "INFO";
export interface OwaspFinding {
  tool: "zap" | "nuclei" | "cdas";
  rule_id: string;
  name: string;
  cwe: number | null;
  owasp: string | null;
  stride: Stride[];
  verdict: OwaspVerdict;
  /** The tool's own rating, verbatim (ZAP riskdesc, Nuclei severity). */
  rating: string;
  method: string;
  url: string;
  evidence: string;
  why: string;
}
export interface OwaspToolRun { id: "zap" | "nuclei"; image: string; outcome: CompanionResult["outcome"]; exit_code: number | null; cleanup_verified: boolean; reasons: string[] }
export interface OwaspScanRecord {
  schema: typeof OWASP_SCAN_SCHEMA;
  status: "PERFORMED" | "PARTIAL" | "NOT_PERFORMED";
  tools: OwaspToolRun[];
  templates: { tag: string; commit: string; tree_sha256: string | null; status: "VERIFIED" | "MISSING" };
  findings: OwaspFinding[];
  /** Per verdict and per OWASP / STRIDE category: counts of FAIL findings. */
  summary: { fail: number; inconclusive: number; info: number; owasp: Record<string, number>; stride: Record<string, number> };
  reasons: string[];
}

const EVIDENCE_CAP = 500;
const cap = (s: string): string => (s.length > EVIDENCE_CAP ? `${s.slice(0, EVIDENCE_CAP)}…` : s);

function classify(cwe: number | null, owaspFromTags: string | null): { owasp: string | null; stride: Stride[] } {
  const row = cwe !== null ? CWE_MAP[cwe] : undefined;
  if (row) return { owasp: row.owasp, stride: [...row.stride] };
  if (owaspFromTags) return { owasp: owaspFromTags, stride: [...(OWASP_STRIDE[owaspFromTags] ?? [])] };
  return { owasp: null, stride: [] };
}

/** ZAP traditional-json report -> findings (one per alert instance, capped at 20 instances per alert). */
export function parseZapReport(text: string): OwaspFinding[] {
  let j: { site?: { alerts?: Record<string, unknown>[] }[] };
  try { j = JSON.parse(text) as typeof j; } catch (e) { logSwallowed("owasp.parse_zap_report_failed", e, {}, "INFO"); return []; }
  const out: OwaspFinding[] = [];
  for (const site of j.site ?? []) for (const a of site.alerts ?? []) {
    const risk = Number(a.riskcode ?? 0), conf = Number(a.confidence ?? 2);
    const cweN = Number(a.cweid);
    const cwe = Number.isInteger(cweN) && cweN > 0 ? cweN : null;
    const { owasp, stride } = classify(cwe, null);
    const verdict: OwaspVerdict = risk === 0 || conf === 0 ? "INFO" : conf === 1 ? "INCONCLUSIVE" : "FAIL";
    const why = risk === 0 ? "informational alert" : conf === 0 ? "ZAP marks it a false positive" : conf === 1 ? "ZAP rates its own confidence low" : `ZAP risk ${String(a.riskdesc ?? risk)}`;
    const instances = (Array.isArray(a.instances) ? a.instances : [{}]) as Record<string, unknown>[];
    for (const inst of instances.slice(0, 20)) out.push({
      tool: "zap", rule_id: `ZAP-${String(a.pluginid ?? "?")}`, name: String(a.alert ?? a.name ?? ""), cwe, owasp, stride, verdict,
      rating: String(a.riskdesc ?? ""), method: String(inst.method ?? "GET"), url: String(inst.uri ?? ""),
      evidence: cap([inst.param ? `param ${String(inst.param)}` : "", inst.attack ? `attack ${String(inst.attack)}` : "", String(inst.evidence ?? "")].filter(Boolean).join("; ")), why,
    });
  }
  return out.sort((x, y) => (x.rule_id + x.url < y.rule_id + y.url ? -1 : x.rule_id + x.url > y.rule_id + y.url ? 1 : 0));
}

/** A present file is not a completed scan: require the expected ZAP JSON report shape. */
export function validZapReport(text: string): boolean {
  try {
    const report: unknown = JSON.parse(text);
    if (typeof report !== "object" || report === null || !Array.isArray((report as { site?: unknown }).site)) return false;
    return (report as { site: unknown[] }).site.every((site) => typeof site === "object" && site !== null
      && Array.isArray((site as { alerts?: unknown }).alerts));
  } catch {
    return false;
  }
}

/** Empty output is a valid no-match result; every nonempty Nuclei JSONL line must be a JSON object. */
export function validNucleiOutput(text: string): boolean {
  return text.split(/\r?\n/).every((line) => {
    if (!line.trim()) return true;
    try { const value: unknown = JSON.parse(line); return typeof value === "object" && value !== null && !Array.isArray(value); }
    catch { return false; }
  });
}

/** Nuclei JSONL -> findings (one per match). */
export function parseNucleiJsonl(text: string): OwaspFinding[] {
  const out: OwaspFinding[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim().startsWith("{")) continue;
    let j: Record<string, unknown>;
    try { j = JSON.parse(line) as Record<string, unknown>; } catch (e) { logSwallowed("owasp.parse_nuclei_jsonl_failed", e, {}, "INFO"); continue; }
    const info = (j.info ?? {}) as { name?: string; severity?: string; tags?: string[] | string; classification?: { "cwe-id"?: string[] | null } };
    const sev = String(info.severity ?? "unknown").toLowerCase();
    const cweTxt = (info.classification?.["cwe-id"] ?? [])[0] ?? "";
    const cweN = Number(/(\d+)/.exec(cweTxt)?.[1]);
    const cwe = Number.isInteger(cweN) && cweN > 0 ? cweN : null;
    const tags = (Array.isArray(info.tags) ? info.tags : String(info.tags ?? "").split(",")).map((t) => t.trim().toLowerCase());
    const tagOwasp = TAG_OWASP.find(([t]) => tags.includes(t))?.[1] ?? null;
    const { owasp, stride } = classify(cwe, tagOwasp);
    const verdict: OwaspVerdict = sev === "info" ? "INFO" : sev === "unknown" ? "INCONCLUSIVE" : "FAIL";
    const matcher = j["matcher-name"] ? `:${String(j["matcher-name"])}` : "";
    const extracted = Array.isArray(j["extracted-results"]) ? (j["extracted-results"] as unknown[]).map(String).join(", ") : "";
    out.push({
      tool: "nuclei", rule_id: `NUCLEI-${String(j["template-id"] ?? "?")}${matcher}`, name: String(info.name ?? ""), cwe, owasp, stride, verdict,
      rating: sev, method: String(/^([A-Z]+) /.exec(String(j.request ?? ""))?.[1] ?? "GET"), url: String(j["matched-at"] ?? j.url ?? ""),
      evidence: cap(extracted || String(j.response ?? "").split("\r\n\r\n")[0] || ""),
      why: sev === "info" ? "informational template" : sev === "unknown" ? "template severity unknown" : `Nuclei template severity ${sev} matched`,
    });
  }
  return out.sort((x, y) => (x.rule_id + x.url < y.rule_id + y.url ? -1 : x.rule_id + x.url > y.rule_id + y.url ? 1 : 0));
}

/** The ZAP automation plan (JSON is valid YAML): seed every declared/derived request, spider, passive scan, active scan, report. */
export function zapPlan(cfg: Pick<AdversaryConfig, "target" | "requests">): string {
  const base = `http://127.0.0.1:${cfg.target.port}`;
  const seen = new Set<string>();
  const requests: Record<string, unknown>[] = [];
  for (const r of cfg.requests) {
    let path = r.path;
    for (const [k, v] of Object.entries(r.path_params)) path = path.replace(`{${k}}`, encodeURIComponent(String(v)));
    const q = Object.entries(r.query).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join("&");
    const url = `${base}${path}${q ? `?${q}` : ""}`;
    const key = `${r.method} ${url}`;
    if (seen.has(key)) continue;
    seen.add(key);
    requests.push({ url, method: r.method, ...(r.body !== null ? { data: JSON.stringify(r.body), headers: ["Content-Type: application/json"] } : {}) });
  }
  if (requests.length === 0) requests.push({ url: `${base}/`, method: "GET" });
  return JSON.stringify({
    env: { contexts: [{ name: "target", urls: [base] }], parameters: { failOnError: false, progressToStdout: true } },
    jobs: [
      { type: "requestor", requests },
      // ZAP's own defaults throughout (no time limits): the scan runs every rule to completion.
      { type: "spider", parameters: { context: "target" } },
      { type: "passiveScan-wait" },
      { type: "activeScan", parameters: { context: "target" } },
      { type: "passiveScan-wait" },
      { type: "report", parameters: { template: "traditional-json", reportDir: "/zap/wrk", reportFile: "zap-report.json" } },
    ],
  }, null, 1);
}

/** The verified templates directory in the current run's scratch space, or null when it is missing or does not match the pin. */
export function nucleiTemplatesDir(cacheRoot: string): { dir: string; sha256: string } | null {
  const dir = join(cacheRoot, "nuclei-templates", NUCLEI_TEMPLATES.commit);
  if (!existsSync(join(dir, "http"))) return null;
  const d = treeDigest(dir);
  return d.ok && d.sha256 === NUCLEI_TEMPLATES.tree_sha256 ? { dir, sha256: d.sha256 } : null;
}

/** Fetch the pinned templates commit into the run's scratch space and verify the selected subset. Returns the reason on failure. */
export async function provisionNucleiTemplates(cacheRoot: string, fetchBytes: (url: string) => Promise<Buffer>, logger: Logger = noopLogger): Promise<string | null> {
  const dir = join(cacheRoot, "nuclei-templates", NUCLEI_TEMPLATES.commit);
  const failed = (reason: string): string => { logger.event("adversary.nuclei_templates.provision_failed", { reason }, "WARN"); return reason; };
  rmSync(dir, { recursive: true, force: true });
  let files: Map<string, Buffer> | string;
  try { files = untarFiles(gunzipSync(await fetchBytes(NUCLEI_TEMPLATES.url))); } catch (e) { logSwallowed("owasp.failed_failed", e);  return failed(`nuclei-templates download failed: ${(e as Error).message}`); }
  if (typeof files === "string") return failed(`nuclei-templates archive rejected: ${files}`);
  for (const [rel, bytes] of files) {
    if (!NUCLEI_TEMPLATES.keep(rel)) continue;
    const abs = join(dir, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, bytes);
  }
  if (nucleiTemplatesDir(cacheRoot)) return null;
  const got = treeDigest(dir);
  rmSync(dir, { recursive: true, force: true });
  return failed(`nuclei-templates ${NUCLEI_TEMPLATES.tag} (${NUCLEI_TEMPLATES.commit}) did not match the pinned tree digest (got ${got.ok ? got.sha256 : got.reason}); nothing was kept`);
}

export interface OwaspCompanionOptions {
  cfg: Pick<AdversaryConfig, "target" | "requests">;
  /** An empty CDAS scratch directory: ZAP's plan and report and Nuclei's output go here (the only writable host mount). */
  outDir: string;
  cacheRoot: string;
  /** Filled in place by the hook (the adversary run passes the same object into its result). */
  record: OwaspScanRecord;
  logger?: Logger;
}

export function emptyOwaspRecord(): OwaspScanRecord {
  return { schema: OWASP_SCAN_SCHEMA, status: "NOT_PERFORMED", tools: [], templates: { tag: NUCLEI_TEMPLATES.tag, commit: NUCLEI_TEMPLATES.commit, tree_sha256: null, status: "MISSING" },
    findings: [], summary: { fail: 0, inconclusive: 0, info: 0, owasp: {}, stride: {} }, reasons: [] };
}

export function summarize(findings: readonly OwaspFinding[]): OwaspScanRecord["summary"] {
  const s: OwaspScanRecord["summary"] = { fail: 0, inconclusive: 0, info: 0, owasp: {}, stride: {} };
  for (const f of findings) {
    if (f.verdict === "FAIL") s.fail++; else if (f.verdict === "INCONCLUSIVE") s.inconclusive++; else s.info++;
    if (f.verdict !== "FAIL") continue;
    if (f.owasp) s.owasp[f.owasp] = (s.owasp[f.owasp] ?? 0) + 1;
    for (const x of f.stride) s.stride[x] = (s.stride[x] ?? 0) + 1;
  }
  return s;
}

/** The companions option for runAdversary: hold the target, run ZAP then Nuclei on its loopback, release, record. */
/** No time limits: each tool runs its full scan with its own defaults, and the hold lasts until both are done. */
export function owaspCompanions(o: OwaspCompanionOptions): { hold_ms?: number; whileRunning: (name: string, cli: DockerCli) => Promise<void> } {
  const rec = o.record;
  const logger = o.logger ?? noopLogger;
  return {
    whileRunning: async (name, cli) => {
      mkdirSync(o.outDir, { recursive: true });
      const zapDir = join(o.outDir, "zap"), nucDir = join(o.outDir, "nuclei");
      mkdirSync(zapDir, { recursive: true });
      mkdirSync(nucDir, { recursive: true });
      try {
        if (!(await waitHoldReady(cli, name, HOLD_READY))) {
          logger.event("adversary.owasp.hold_not_ready", {}, "WARN");
          rec.reasons.push("the target never became ready for the OWASP companions (hold not reached)"); return;
        }
        writeFileSync(join(zapDir, "plan.yaml"), zapPlan(o.cfg));
        const zap = await runCompanion(cli, name, {
          id: "zap", entrypoint: "zap.sh", argv: ["-cmd", "-silent", "-port", "8090", "-autorun", "/zap/wrk/plan.yaml"],
          mounts: [{ source: zapDir, target: "/zap/wrk", mode: "rw" }], tmpfs: ["/home/zap", "/tmp"], env: { HOME: "/home/zap" },
          memory_mb: 2048, cpus: 2, pids: 512, maxOutputBytes: 16 * 1024 * 1024,
        }, logger);
        const zapReport = join(zapDir, "zap-report.json");
        const zapExists = existsSync(zapReport);
        const zapText = zapExists ? readFileSync(zapReport, "utf8") : "";
        const zapValid = zapExists && validZapReport(zapText);
        const zapOutputReason = !zapExists ? "ZAP wrote no report" : !zapValid ? "ZAP report was not valid traditional-JSON output" : zap.outcome !== "EXITED" || zap.exit_code !== 0 ? `ZAP did not exit successfully (outcome ${zap.outcome}, exit ${String(zap.exit_code)})` : null;
        rec.tools.push({ id: "zap", image: zap.image, outcome: zap.outcome, exit_code: zap.exit_code, cleanup_verified: zap.cleanup_verified,
          reasons: [...zap.reasons, ...(zapOutputReason ? [zapOutputReason] : [])] });
        if (zapValid) rec.findings.push(...parseZapReport(zapText));

        const tpl = nucleiTemplatesDir(o.cacheRoot);
        if (tpl === null) {
          rec.tools.push({ id: "nuclei", image: COMPANION_IMAGES.nuclei.image, outcome: "NOT_RUN", exit_code: null, cleanup_verified: true,
            reasons: [`the pinned nuclei-templates ${NUCLEI_TEMPLATES.tag} were not fetched for this adversary run` ] });
        } else {
          rec.templates = { ...rec.templates, tree_sha256: tpl.sha256, status: "VERIFIED" };
          const nuc = await runCompanion(cli, name, {
            id: "nuclei", argv: ["-u", `http://127.0.0.1:${o.cfg.target.port}`, "-t", "/templates/http", "-ni", "-duc", "-disable-update-check", "-nmhe",
              "-silent", "-jsonl", "-o", "/out/nuclei.jsonl", "-stats=false"],
            mounts: [{ source: tpl.dir, target: "/templates", mode: "ro" }, { source: nucDir, target: "/out", mode: "rw" }], tmpfs: ["/tmp"], env: { HOME: "/tmp" },
            memory_mb: 2048, cpus: 2, pids: 512, maxOutputBytes: 64 * 1024 * 1024,
          }, logger);
          const nucOut = join(nucDir, "nuclei.jsonl");
          const nucExists = existsSync(nucOut);
          const nucText = nucExists ? readFileSync(nucOut, "utf8") : "";
          const nucValid = nucExists && validNucleiOutput(nucText);
          const nucOutputReason = !nucExists ? "Nuclei wrote no JSONL output file" : !nucValid ? "Nuclei output contained malformed JSONL" : nuc.outcome !== "EXITED" || nuc.exit_code !== 0 ? `Nuclei did not exit successfully (outcome ${nuc.outcome}, exit ${String(nuc.exit_code)})` : null;
          rec.tools.push({ id: "nuclei", image: nuc.image, outcome: nuc.outcome, exit_code: nuc.exit_code, cleanup_verified: nuc.cleanup_verified,
            reasons: [...nuc.reasons, ...(nucOutputReason ? [nucOutputReason] : [])] });
          if (nucValid) rec.findings.push(...parseNucleiJsonl(nucText));
        }
      } finally {
        await releaseHold(cli, name, HOLD_RELEASE);
        const ran = rec.tools.filter((t) => t.outcome === "EXITED" && t.exit_code === 0 && t.reasons.length === 0).length;
        rec.status = ran === 2 ? "PERFORMED" : ran === 1 ? "PARTIAL" : "NOT_PERFORMED";
        if (rec.status !== "PERFORMED") rec.reasons.push(...rec.tools.flatMap((t) => t.reasons.map((r) => `${t.id}: ${r}`)));
        if (rec.status !== "PERFORMED") logger.event("adversary.owasp.incomplete", { status: rec.status, reasons: rec.reasons.join("; ") }, "WARN");
        rec.summary = summarize(rec.findings);
      }
    },
  };
}

/**
 * A target that exited during the scan, not stopped by CDAS, was crashed by a scanner request: a denial of service (CWE-248 uncaught
 * exception / CWE-400). One FAIL per exit, with the driver's exit evidence. The crashing request is not identified (two scanners
 * were sending concurrently); the stderr markers say what failed.
 */
export function holdCrashFindings(hold: DriverGroupResult | null | undefined): OwaspFinding[] {
  if (!hold) return [];
  return (hold.exits ?? []).filter((e) => !e.killed_by_cdas).map((e, i) => ({
    tool: "cdas" as const, rule_id: "CDAS-TARGET-CRASH-UNDER-SCAN", name: "The target process exited while being scanned (crash under attack traffic)",
    cwe: 248, owasp: "A04", stride: ["D"] as Stride[], verdict: "FAIL" as const, rating: "crash",
    method: "-", url: `exit #${i + 1}`, evidence: cap([`exit code ${String(e.exit_code)}${e.signal ? ` signal ${e.signal}` : ""}, uptime ${e.uptime_ms} ms`, ...e.stderr_markers, e.stderr_tail.slice(-300)].join(" | ")),
    why: `the target exited on its own during the OWASP scan${hold.hold?.restart_failed ? " and could not be restarted" : "; CDAS restarted it so the scan continued"}`,
  }));
}

/** Why the scan's coverage is incomplete when the target stayed down (restart limit reached or a restart failed); empty otherwise. */
export function holdReasons(hold: DriverGroupResult | null | undefined): string[] {
  if (!hold) return ["the companion hold group was not reported by the driver; whether the target stayed up during the scan is unknown"];
  const h = hold.hold;
  if (!h) return [];
  if (h.restart_failed) return ["the target could not be restarted after a crash during the scan; later scanner requests reached no target, so the scan is incomplete"];
  if (h.target_exited && !h.released) return [`the target crashed again after ${h.restarts} restarts (the limit); later scanner requests reached no target, so the scan is incomplete`];
  return [];
}
