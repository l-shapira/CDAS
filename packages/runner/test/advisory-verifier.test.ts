import { testTempPath } from "../../store/test/helpers.js";
/**
 * Advisory verifier (OSV front line + NIST NVD baseline).
 *
 * Required CI baseline: deterministic replays of OSV/NVD responses recorded live on 2026-10-21
 * (test/fixtures/advisory/*.json, one {method,url,body,status,response} per exchange), plus synthetic responses for the
 * failure modes (missing, stale, malformed, unavailable, unevaluable). None of these touch the network.
 * Supplementary: one live run against api.osv.dev / services.nvd.nist.gov, skipped (with a printed notice) only when offline.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { mkdtempSync, readdirSync, readFileSync, mkdirSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixedClock } from "@cdas/core";
import {
  ADVISORY_HOSTS, NVD_HOST, OSV_HOST, advisoryResultIntact, compareVersions, cvss3BaseScore, httpsAdvisoryTransport,
  severitiesAtOrAbove, verifyAdvisoriesAndToolchain,
  type AdvisoryCheckResult, type AdvisoryRequest, type AdvisoryResponse, type AdvisorySubject, type AdvisoryTransport, type AdvisoryVerifierOptions,
} from "../src/advisory-verifier.js";
import { scannerAdvisorySubjects } from "../src/scanner-provisioning.js";

const FIX = join(import.meta.dirname, "fixtures", "advisory");
const T0 = "2026-10-21T15:00:00.000Z";
const at = (hours: number): string => new Date(Date.parse(T0) + hours * 3600_000).toISOString();
const tmp = (): string => mkdtempSync(join(tmpdir(), "cdas-adv-"));

interface Exchange { method: string; url: string; body: string | null; status: number; response: string }
const load = (f: string): Exchange[] => JSON.parse(readFileSync(join(FIX, f), "utf8")) as Exchange[];
const key = (method: string, url: string, body: string | null | undefined): string => `${method} ${url}\n${body ?? ""}`;

/** Replays recorded exchanges; a request with no recording is collected in `unmatched` (and fails as a transport error). */
function replay(exchanges: Exchange[]): { transport: AdvisoryTransport; requests: AdvisoryRequest[]; unmatched: string[] } {
  const m = new Map(exchanges.map((e) => [key(e.method, e.url, e.body), e]));
  const requests: AdvisoryRequest[] = [];
  const unmatched: string[] = [];
  const transport: AdvisoryTransport = async (req) => {
    requests.push(req);
    const e = m.get(key(req.method, req.url, req.body));
    if (e === undefined) { unmatched.push(key(req.method, req.url, req.body)); throw new Error(`no recorded exchange for ${req.method} ${req.url}`); }
    return { status: e.status, body: e.response };
  };
  return { transport, requests, unmatched };
}

/** Synthetic transport from a handler; records every request. */
function synth(handler: (req: AdvisoryRequest) => AdvisoryResponse | Promise<AdvisoryResponse>): { transport: AdvisoryTransport; requests: AdvisoryRequest[] } {
  const requests: AdvisoryRequest[] = [];
  return { requests, transport: async (req) => { requests.push(req); return handler(req); } };
}
const ok = (data: unknown): AdvisoryResponse => ({ status: 200, body: JSON.stringify(data) });
const nvdCves = (cves: unknown[]): unknown => ({ resultsPerPage: cves.length, startIndex: 0, totalResults: cves.length, vulnerabilities: cves.map((cve) => ({ cve })) });
const nvdProducts = (names: string[]): unknown => ({ resultsPerPage: names.length, startIndex: 0, totalResults: names.length, products: names.map((cpeName) => ({ cpe: { cpeName } })) });
/** Clean answers: OSV has no advisories, NVD has no CVEs and no CPE product. */
const clean = (req: AdvisoryRequest): AdvisoryResponse =>
  req.url.startsWith(`https://${OSV_HOST}/`) ? ok({}) : req.url.includes("/cpes/2.0") ? ok(nvdProducts([])) : ok(nvdCves([]));
const failing: AdvisoryTransport = () => Promise.reject(new Error("network must not be used"));

const TOOL: AdvisorySubject = { id: "tool", version: "1.4.2", osv: { ecosystem: "Go", name: "example.com/acme/tool" }, nvd: { cpe: "cpe:2.3:a:acme:tool" } };
const noSleep = { sleep: async (): Promise<void> => {} };
const opts = (o: Partial<AdvisoryVerifierOptions> & { cacheRoot: string }): AdvisoryVerifierOptions => ({ clock: fixedClock(T0), ...noSleep, ...o });

/** NVD CVE record; `match` is merged into a vulnerable cpeMatch for acme:tool. */
function cve(id: string, match: Record<string, unknown>, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id, vulnStatus: "Analyzed", descriptions: [{ lang: "en", value: `${id} description` }],
    metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseSeverity: "HIGH" } }] },
    configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*", ...match }] }] }],
    ...extra,
  };
}
const withNvd = (cves: unknown[]) => (req: AdvisoryRequest): AdvisoryResponse => (req.url.includes("virtualMatchString") ? ok(nvdCves(cves)) : clean(req));

/** A result must never report CURRENT data or VERIFIED when any subject tier failed to get current data. */
function assertNoFalsePass(r: AdvisoryCheckResult): void {
  const failed = (s: string): boolean => s === "STALE" || s === "UNAVAILABLE" || s === "MALFORMED";
  if (r.subjects.some((s) => failed(s.osv.state))) expect(r.tier1_frontline_provider.status).not.toBe("CURRENT");
  if (r.subjects.some((s) => failed(s.nvd.state))) expect(r.tier2_secondary_nist.status).not.toBe("CURRENT");
  if (r.subjects.some((s) => failed(s.osv.state) || failed(s.nvd.state) || s.osv.state === "INCONCLUSIVE" || s.nvd.state === "INCONCLUSIVE")) expect(r.summary).not.toBe("VERIFIED");
  expect(advisoryResultIntact(r)).toBe(true);
}

// NVD_ENV_FILE pointing at a file that does not exist stops the resolver from reading a real nvd.env on this machine
// (for example one beside the checkout), so these tests behave the same with or without a developer's key.
beforeAll(() => { vi.stubEnv("NVD_API_KEY", ""); vi.stubEnv("NVD_ENV_FILE", join(testTempPath(import.meta.url, "vitest"), "no-such-nvd.env")); });
afterAll(() => { vi.unstubAllEnvs(); });

describe("recorded fixtures (2026-10-21)", () => {
  it("pinned scanners: trivy 0.76.0 is flagged CRITICAL through GO-2026-4919; four scanners have no NVD product", async () => {
    const rp = replay(load("scanners-2026-10-21.json"));
    const sleeps: number[] = [];
    const r = await verifyAdvisoriesAndToolchain(scannerAdvisorySubjects(), opts({ cacheRoot: tmp(), transport: rp.transport, sleep: async (ms) => { sleeps.push(ms); } }));
    expect(rp.unmatched).toEqual([]);
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
    expect(r.tier1_frontline_provider.status).toBe("CURRENT");
    expect(r.tier2_secondary_nist.status).toBe("CURRENT");
    expect(r.findings).toHaveLength(1);
    const f = r.findings[0]!;
    expect(f).toMatchObject({ subject: "cdas.supply_chain.trivy", version: "0.76.0", id: "CVE-2026-33634", severity: "CRITICAL", blocking: true, sources: ["OSV"], matched_by: ["GO-2026-4919"] });
    expect(f.aliases).toEqual(expect.arrayContaining(["GHSA-69fq-xp46-6x23", "GO-2026-4919"]));
    expect(f.severity_source).toContain("GHSA-69fq-xp46-6x23 database_specific.severity");
    expect(r.subjects.filter((s) => s.nvd.state === "NO_NVD_PRODUCT").map((s) => s.id).sort()).toEqual(
      ["cdas.ci.zizmor", "cdas.supply_chain.gitleaks", "cdas.supply_chain.osv_scanner", "cdas.supply_chain.scorecard"]);
    expect(r.subjects.filter((s) => s.nvd.state === "CHECKED").map((s) => s.id).sort()).toEqual(["cdas.supply_chain.dependency_check", "cdas.supply_chain.trivy"]);
    expect(r.subjects.every((s) => s.osv.state === "CHECKED")).toBe(true);
    // Six NVD requests without a key: a 6.5 s gap before each after the first.
    expect(sleeps).toEqual([6500, 6500, 6500, 6500, 6500]);
    assertNoFalsePass(r);
  });

  it("is deterministic: the same data and clock give the same digests and receipt", async () => {
    const run = async (): Promise<AdvisoryCheckResult> =>
      verifyAdvisoriesAndToolchain(scannerAdvisorySubjects(), opts({ cacheRoot: tmp(), transport: replay(load("scanners-2026-10-21.json")).transport }));
    const [a, b] = [await run(), await run()];
    expect(a.receiptHash).toMatch(/^[0-9a-f]{64}$/);
    expect(b.receiptHash).toBe(a.receiptHash);
    expect(b.tier1_frontline_provider.dataDigest).toBe(a.tier1_frontline_provider.dataDigest);
    expect(b.tier2_secondary_nist.dataDigest).toBe(a.tier2_secondary_nist.dataDigest);
  });

  it("trivy 0.57.1: OSV and NVD records merge by alias; the threshold includes the threshold severity and above", async () => {
    const subject: AdvisorySubject = { id: "trivy", version: "0.57.1", osv: { ecosystem: "Go", name: "github.com/aquasecurity/trivy" }, nvd: { cpe: "cpe:2.3:a:aquasec:trivy" } };
    const run = async (blockingThreshold?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"): Promise<AdvisoryCheckResult> => {
      const rp = replay(load("trivy-0.57.1-2026-10-21.json"));
      const r = await verifyAdvisoriesAndToolchain([subject], opts({ cacheRoot: tmp(), transport: rp.transport, blockingThreshold }));
      expect(rp.unmatched).toEqual([]);
      return r;
    };
    const high = await run();
    expect(high.summary).toBe("TOOLCHAIN_COMPROMISED");
    expect(high.findings.map((f) => [f.id, f.severity, f.blocking])).toEqual([
      ["CVE-2026-54448", "HIGH", true], ["CVE-2026-55092", "HIGH", true], ["CVE-2026-63328", "MEDIUM", false]]);
    expect(high.findings[0]!.sources).toEqual(["NIST_NVD", "OSV"]);
    expect(high.findings[0]!.matched_by).toEqual(expect.arrayContaining(["CVE-2026-54448", "GO-2026-5983"]));

    const medium = await run("MEDIUM");
    expect(medium.blockingThreshold).toBe("MEDIUM");
    expect(medium.findings.every((f) => f.blocking)).toBe(true);
    expect(medium.summary).toBe("TOOLCHAIN_COMPROMISED");

    const critical = await run("CRITICAL");
    expect(critical.findings.some((f) => f.blocking)).toBe(false);
    expect(critical.summary).toBe("VERIFIED");
    assertNoFalsePass(critical);
  });

  it("CPython 3.12.4 via NVD: product CVEs are kept, platform-only CVEs are excluded", async () => {
    const ex = load("cpython-3.12.4-2026-10-21.json");
    const rp = replay(ex);
    const r = await verifyAdvisoriesAndToolchain([{ id: "cpython", version: "3.12.4", nvd: { cpe: "cpe:2.3:a:python:python" } }], opts({ cacheRoot: tmp(), transport: rp.transport }));
    expect(rp.unmatched).toEqual([]);
    expect(r.findings).toHaveLength(16);
    expect(r.findings.every((f) => f.sources.join() === "NIST_NVD" && f.severity !== "UNKNOWN")).toBe(true);
    expect(r.findings.filter((f) => f.blocking).map((f) => f.id).sort()).toEqual(
      ["CVE-2024-6232", "CVE-2024-7592", "CVE-2024-9287", "CVE-2025-13836", "CVE-2026-15308", "CVE-2026-3087", "CVE-2026-3644", "CVE-2026-7210"]);
    expect(r.reasons).toContain("cpython@3.12.4: 2 CVE(s) matched only as a platform or another product's configuration and do not apply");
    const returned = (JSON.parse(ex[0]!.response) as { vulnerabilities: { cve: { id: string } }[] }).vulnerabilities.map((v) => v.cve.id);
    const excluded = returned.filter((id) => !r.findings.some((f) => f.id === id));
    expect(excluded).toHaveLength(2);
    expect(excluded).toContain("CVE-2020-29396");
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
  });
});

describe("clean data", () => {
  it("VERIFIED only when every subject is checked by a source and nothing is found", async () => {
    const s = synth(clean);
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.summary).toBe("VERIFIED");
    expect(r.subjects[0]).toMatchObject({ osv: { state: "CHECKED" }, nvd: { state: "CHECKED" } });
    expect(r.tier1_frontline_provider).toMatchObject({ status: "CURRENT", oldestDataAt: T0 });
    expect(r.tier2_secondary_nist).toMatchObject({ status: "CURRENT", oldestDataAt: T0 });
    expect(s.requests.map((q) => new URL(q.url).hostname).sort()).toEqual([OSV_HOST, NVD_HOST].sort());
    assertNoFalsePass(r);
  });

  it("no subjects is INCONCLUSIVE, never VERIFIED", async () => {
    const r = await verifyAdvisoriesAndToolchain([], opts({ cacheRoot: tmp(), transport: failing }));
    expect(r.summary).toBe("INCONCLUSIVE");
    expect(r.reasons).toContain("no subjects were given, so nothing was verified");
  });

  it("a subject no source covers is INCONCLUSIVE", async () => {
    const r1 = await verifyAdvisoriesAndToolchain([{ id: "x", version: "1.0.0" }], opts({ cacheRoot: tmp(), transport: synth(clean).transport }));
    expect(r1.summary).toBe("INCONCLUSIVE");
    expect(r1.reasons.join("\n")).toContain("no advisory source covers this subject");
    // NVD confirms it has no product, and there is no OSV package: still nothing checked the version.
    const r2 = await verifyAdvisoriesAndToolchain([{ id: "x", version: "1.0.0", nvd: { absentProduct: "x" } }], opts({ cacheRoot: tmp(), transport: synth(clean).transport }));
    expect(r2.subjects[0]!.nvd.state).toBe("NO_NVD_PRODUCT");
    expect(r2.summary).toBe("INCONCLUSIVE");
  });

  it("a malformed CPE in the catalog is INCONCLUSIVE and not queried", async () => {
    const s = synth(clean);
    const r = await verifyAdvisoriesAndToolchain([{ ...TOOL, nvd: { cpe: "cpe:2.3:a:*:tool" } }], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.subjects[0]!.nvd.state).toBe("INCONCLUSIVE");
    expect(r.summary).toBe("INCONCLUSIVE");
    expect(s.requests.some((q) => q.url.includes("virtualMatchString"))).toBe(false);
  });

  it("an absent NVD product that NVD now lists is INCONCLUSIVE until the catalog maps it", async () => {
    const s = synth((req) => (req.url.includes("/cpes/2.0") ? ok(nvdProducts(["cpe:2.3:a:acme:tool:1.0:*:*:*:*:*:*:*"])) : clean(req)));
    const r = await verifyAdvisoriesAndToolchain([{ ...TOOL, nvd: { absentProduct: "tool" } }], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.subjects[0]!.nvd.state).toBe("INCONCLUSIVE");
    expect(r.summary).toBe("INCONCLUSIVE");
    expect(r.reasons.join("\n")).toContain("the catalog must map this subject to its CPE");
  });
});

describe("advisory responses are never cached", () => {
  it("fetches every review afresh and writes no response files", async () => {
    const root = tmp();
    const first = synth(clean);
    const a = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: root, transport: first.transport }));
    expect(a.summary).toBe("VERIFIED");
    expect(first.requests).toHaveLength(2);
    expect([...a.tier1_frontline_provider.responses, ...a.tier2_secondary_nist.responses].every((x) => !x.from_cache && x.fetched_at === T0)).toBe(true);
    expect(readdirSync(root)).toEqual([]);
    const second = synth(clean);
    const b = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: root, clock: fixedClock(at(23)), transport: second.transport }));
    expect(b.summary).toBe("VERIFIED");
    expect(second.requests).toHaveLength(2);
    expect(readdirSync(root)).toEqual([]);
  });

  it("offline mode never reads pre-existing response files", async () => {
    const root = tmp();
    mkdirSync(join(root, "advisories"), { recursive: true });
    writeFileSync(join(root, "advisories", "stale-entry.json"), JSON.stringify({ schema: "cdas.advisory_cache.v1", data: JSON.stringify({ vulns: [] }) }));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: root, offline: true, transport: failing }));
    expect(r.summary).toBe("ADVISORY_DATA_STALE");
    expect(r.subjects[0]).toMatchObject({ osv: { state: "UNAVAILABLE" }, nvd: { state: "UNAVAILABLE" } });
    expect(r.reasons.join("\n")).toContain("advisory response caching is disabled");
    expect(readdirSync(join(root, "advisories"))).toEqual(["stale-entry.json"]);
    assertNoFalsePass(r);
  });
});

describe("malformed and unavailable data never pass", () => {
  const cases: [string, (req: AdvisoryRequest) => AdvisoryResponse, "osv" | "nvd", string][] = [
    ["OSV answers non-JSON", (q) => (q.url.includes(OSV_HOST) ? { status: 200, body: "<html>maintenance</html>" } : clean(q)), "osv", "response is not JSON"],
    ["OSV 'vulns' is not an array", (q) => (q.url.includes(OSV_HOST) ? ok({ vulns: {} }) : clean(q)), "osv", "'vulns' is not an array"],
    ["OSV vulnerability without id", (q) => (q.url.includes(OSV_HOST) ? ok({ vulns: [{ summary: "x" }] }) : clean(q)), "osv", "a vulnerability has no id"],
    ["OSV answers a JSON array", (q) => (q.url.includes(OSV_HOST) ? ok([]) : clean(q)), "osv", "not an object"],
    ["NVD without totalResults", (q) => (q.url.includes(NVD_HOST) ? ok({ vulnerabilities: [] }) : clean(q)), "nvd", "'totalResults'/'startIndex' missing"],
    ["NVD CVE without id", (q) => (q.url.includes(NVD_HOST) ? ok({ ...(nvdCves([]) as object), totalResults: 1, vulnerabilities: [{ cve: {} }] }) : clean(q)), "nvd", "a CVE has no id"],
    ["NVD answers an empty body", (q) => (q.url.includes(NVD_HOST) ? { status: 200, body: "" } : clean(q)), "nvd", "response is not JSON"],
  ];
  for (const [name, handler, tier, reason] of cases) {
    it(`${name}: MALFORMED, ADVISORY_DATA_STALE, nothing cached`, async () => {
      const root = tmp();
      const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: root, transport: synth(handler).transport }));
      expect(r.subjects[0]![tier].state).toBe("MALFORMED");
      expect((tier === "osv" ? r.tier1_frontline_provider : r.tier2_secondary_nist).status).toBe("MALFORMED");
      expect(r.summary).toBe("ADVISORY_DATA_STALE");
      expect(r.reasons.join("\n")).toContain(reason);
      assertNoFalsePass(r);
      // The malformed answer was not cached: an offline rerun has nothing for that tier.
      const again = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: root, offline: true, transport: failing }));
      expect(again.subjects[0]![tier].state).toBe("UNAVAILABLE");
    });
  }

  it("a malformed GHSA lookup also fails the tier", async () => {
    const s = synth((q) =>
      q.url.endsWith("/v1/query") ? ok({ vulns: [{ id: "GO-2026-0001", aliases: ["GHSA-aaaa-bbbb-cccc"] }] })
      : q.url.includes("/v1/vulns/") ? ok({ no: "id" }) : clean(q));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.subjects[0]!.osv.state).toBe("MALFORMED");
    expect(r.summary).toBe("ADVISORY_DATA_STALE");
  });

  it("HTTP 500/429/503 are retried with back-off and can recover", async () => {
    let n = 0;
    const sleeps: number[] = [];
    const s = synth((q) => (q.url.includes(OSV_HOST) && n++ < 2 ? { status: n === 1 ? 500 : 429, body: "" } : clean(q)));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport, sleep: async (ms) => { sleeps.push(ms); } }));
    expect(r.summary).toBe("VERIFIED");
    expect(s.requests.filter((q) => q.url.includes(OSV_HOST))).toHaveLength(3);
    expect(sleeps).toEqual([6000, 12000]);
  });

  it("persistent 503 gives up after three attempts: UNAVAILABLE", async () => {
    const s = synth((q) => (q.url.includes(NVD_HOST) ? { status: 503, body: "" } : clean(q)));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(s.requests.filter((q) => q.url.includes(NVD_HOST))).toHaveLength(3);
    expect(r.subjects[0]!.nvd.state).toBe("UNAVAILABLE");
    expect(r.summary).toBe("ADVISORY_DATA_STALE");
    expect(r.reasons.join("\n")).toContain("answered HTTP 503");
    assertNoFalsePass(r);
  });

  it("HTTP 404 is not retried: UNAVAILABLE", async () => {
    const s = synth((q) => (q.url.includes(OSV_HOST) ? { status: 404, body: "not found" } : clean(q)));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(s.requests.filter((q) => q.url.includes(OSV_HOST))).toHaveLength(1);
    expect(r.subjects[0]!.osv.state).toBe("UNAVAILABLE");
    expect(r.summary).toBe("ADVISORY_DATA_STALE");
  });

  it("a network error is retried, then UNAVAILABLE", async () => {
    const s = synth(() => { throw new Error("ECONNRESET"); });
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(s.requests).toHaveLength(6);
    expect(r.subjects[0]).toMatchObject({ osv: { state: "UNAVAILABLE" }, nvd: { state: "UNAVAILABLE" } });
    expect(r.reasons.join("\n")).toContain("ECONNRESET");
    expect(r.summary).toBe("ADVISORY_DATA_STALE");
  });

  it("a blocking finding still reports TOOLCHAIN_COMPROMISED when the other tier is stale", async () => {
    const s = synth((q) => (q.url.includes(OSV_HOST) ? ok({ vulns: [{ id: "GHSA-1111-2222-3333", database_specific: { severity: "CRITICAL" } }] }) : { status: 404, body: "" }));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
    expect(r.tier2_secondary_nist.status).toBe("UNAVAILABLE");
  });
});

describe("severity", () => {
  it("cvss3BaseScore follows the CVSS v3.1 specification", () => {
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")).toBe(10);
    expect(cvss3BaseScore("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")).toBe(5.5);
    expect(cvss3BaseScore("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")).toBe(6.1);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")).toBe(0);
    expect(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")).toBeNull();
    expect(cvss3BaseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")).toBeNull();
    expect(cvss3BaseScore("AV:N/AC:L/Au:N/C:P/I:P/A:P")).toBeNull();
  });

  it("severitiesAtOrAbove includes the threshold itself", () => {
    expect(severitiesAtOrAbove("MEDIUM")).toEqual(["CRITICAL", "HIGH", "MEDIUM"]);
    expect(severitiesAtOrAbove("CRITICAL")).toEqual(["CRITICAL"]);
    expect(severitiesAtOrAbove("LOW")).toEqual(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  });

  it("an advisory with no severity anywhere is UNKNOWN and the result INCONCLUSIVE (not VERIFIED, not blocking)", async () => {
    const s = synth((q) => (q.url.endsWith("/v1/query") ? ok({ vulns: [{ id: "GO-2026-0002", summary: "unrated" }] }) : clean(q)));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.findings).toMatchObject([{ id: "GO-2026-0002", severity: "UNKNOWN", blocking: false }]);
    expect(r.summary).toBe("INCONCLUSIVE");
    expect(r.reasons).toContain("tool@1.4.2: GO-2026-0002 has no established severity");
  });

  it("missing severity is resolved from a GHSA alias's CVSS vector, then from NVD by CVE id", async () => {
    const s = synth((q) => {
      if (q.url.endsWith("/v1/query")) return ok({ vulns: [
        { id: "GO-2026-0003", aliases: ["GHSA-aaaa-bbbb-cccc"] },
        { id: "GO-2026-0004", aliases: ["CVE-2026-0004"] },
      ] });
      if (q.url.endsWith("/v1/vulns/GHSA-aaaa-bbbb-cccc")) return ok({ id: "GHSA-aaaa-bbbb-cccc", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" }] });
      if (q.url.includes("cveId=CVE-2026-0004")) return ok(nvdCves([{ id: "CVE-2026-0004", metrics: { cvssMetricV31: [{ type: "Secondary", cvssData: { baseSeverity: "CRITICAL" } }] } }]));
      return clean(q);
    });
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.findings.map((f) => [f.id, f.severity, f.blocking])).toEqual([["CVE-2026-0004", "CRITICAL", true], ["GHSA-aaaa-bbbb-cccc", "MEDIUM", false]]);
    expect(r.findings[1]!.severity_source).toContain("= 5.5");
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
  });

  it("NVD: Primary is preferred over Secondary, and NONE is reported as LOW", async () => {
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), blockingThreshold: "LOW", transport: synth(withNvd([
      cve("CVE-2026-1001", { versionEndExcluding: "2.0" }, { metrics: { cvssMetricV40: [{ type: "Secondary", cvssData: { baseSeverity: "CRITICAL" } }], cvssMetricV31: [{ type: "Primary", cvssData: { baseSeverity: "MEDIUM" } }] } }),
      cve("CVE-2026-1002", { versionEndExcluding: "2.0" }, { metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseSeverity: "NONE" } }] } }),
    ])).transport }));
    expect(r.findings.map((f) => [f.id, f.severity])).toEqual([["CVE-2026-1001", "MEDIUM"], ["CVE-2026-1002", "LOW"]]);
  });
});

describe("NVD configuration evaluation", () => {
  const run = async (cves: unknown[]): Promise<AdvisoryCheckResult> =>
    verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: synth(withNvd(cves)).transport }));

  it("ranges and exact versions that cover the subject apply", async () => {
    const r = await run([
      cve("CVE-2026-2001", { versionStartIncluding: "1.0", versionEndExcluding: "1.5" }),
      cve("CVE-2026-2002", { criteria: "cpe:2.3:a:acme:tool:1.4.2:*:*:*:*:*:*:*" }),
      cve("CVE-2026-2003", { versionEndIncluding: "1.4.2" }),
    ]);
    expect(r.findings.map((f) => f.id)).toEqual(["CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003"]);
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
  });

  it("ranges that miss, other products, non-vulnerable platforms, update-specific and Rejected CVEs do not apply", async () => {
    const r = await run([
      cve("CVE-2026-3001", { versionEndExcluding: "1.4.2" }),
      cve("CVE-2026-3002", { versionStartExcluding: "1.4.2" }),
      cve("CVE-2026-3003", { criteria: "cpe:2.3:a:acme:other:*:*:*:*:*:*:*:*" }),
      cve("CVE-2026-3004", { vulnerable: false }),
      cve("CVE-2026-3005", { criteria: "cpe:2.3:a:acme:tool:1.4.2:rc1:*:*:*:*:*:*" }),
      cve("CVE-2026-3006", {}, { vulnStatus: "Rejected" }),
      cve("CVE-2026-3007", { criteria: "cpe:2.3:a:acme:tool:1.4.1:*:*:*:*:*:*:*" }),
    ]);
    expect(r.findings).toEqual([]);
    expect(r.summary).toBe("VERIFIED");
    expect(r.reasons).toContain("tool@1.4.2: 6 CVE(s) matched only as a platform or another product's configuration and do not apply");
  });

  it("a non-numeric range bound or a negated node cannot be evaluated: INCONCLUSIVE", async () => {
    for (const c of [
      cve("CVE-2026-4001", { versionEndExcluding: "2.0-beta" }),
      cve("CVE-2026-4002", {}, { configurations: [{ nodes: [{ negate: true, cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*" }] }] }] }),
    ]) {
      const r = await run([c]);
      expect(r.subjects[0]!.nvd.state).toBe("INCONCLUSIVE");
      expect(r.summary).toBe("INCONCLUSIVE");
      expect(r.reasons.join("\n")).toContain("cannot evaluate");
    }
  });

  it("withdrawn OSV advisories are ignored", async () => {
    const s = synth((q) => (q.url.endsWith("/v1/query") ? ok({ vulns: [{ id: "GO-2026-0009", withdrawn: "2026-01-01T00:00:00Z", database_specific: { severity: "CRITICAL" } }] }) : clean(q)));
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.findings).toEqual([]);
    expect(r.summary).toBe("VERIFIED");
  });

  it("NVD results are paged until totalResults", async () => {
    const pages = [cve("CVE-2026-5001", { versionEndExcluding: "2.0" }), cve("CVE-2026-5002", { versionEndExcluding: "2.0" })];
    const s = synth((q) => {
      if (!q.url.includes("virtualMatchString")) return clean(q);
      const start = Number(new URL(q.url).searchParams.get("startIndex"));
      return ok({ resultsPerPage: 1, startIndex: start, totalResults: 2, vulnerabilities: [{ cve: pages[start] }] });
    });
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.findings.map((f) => f.id)).toEqual(["CVE-2026-5001", "CVE-2026-5002"]);
  });

  it("OSV results are paged by next_page_token", async () => {
    const s = synth((q) => {
      if (!q.url.endsWith("/v1/query")) return clean(q);
      const tok = (JSON.parse(q.body ?? "{}") as { page_token?: string }).page_token;
      return tok === undefined
        ? ok({ vulns: [{ id: "GO-2026-0010", database_specific: { severity: "LOW" } }], next_page_token: "p2" })
        : ok({ vulns: [{ id: "GO-2026-0011", database_specific: { severity: "LOW" } }] });
    });
    const r = await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(r.findings.map((f) => f.id)).toEqual(["GO-2026-0010", "GO-2026-0011"]);
    expect(r.summary).toBe("VERIFIED");
  });

  it("compareVersions handles dotted numeric versions only", () => {
    expect(compareVersions("1.4.2", "1.4.10")).toBe(-1);
    expect(compareVersions("v2.0", "2.0.0")).toBe(0);
    expect(compareVersions("3.12.4", "3.12.3")).toBe(1);
    expect(compareVersions("1.0-beta", "1.0")).toBeNull();
    expect(compareVersions("", "1")).toBeNull();
  });
});

describe("request hygiene and receipt", () => {
  it("only the two allowlisted hosts are contacted; the NVD key goes only to NVD and is never stored", async () => {
    const root = tmp();
    const secret = "test-nvd-key-0123456789";
    const sleeps: number[] = [];
    const s = synth(withNvd([]));
    const r = await verifyAdvisoriesAndToolchain([TOOL, { ...TOOL, id: "tool2", version: "2.0.0" }], opts({ cacheRoot: root, nvdApiKey: secret, transport: s.transport, sleep: async (ms) => { sleeps.push(ms); } }));
    for (const q of s.requests) {
      const u = new URL(q.url);
      expect(u.protocol).toBe("https:");
      expect(ADVISORY_HOSTS).toContain(u.hostname);
      expect(q.headers.apiKey).toBe(u.hostname === NVD_HOST ? secret : undefined);
    }
    expect(sleeps).toEqual([700]);
    expect(JSON.stringify(r)).not.toContain(secret);
    expect(existsSync(join(root, "advisories"))).toBe(false);
  });

  it("an empty key (option or environment) means no key: no header and the keyless pace", async () => {
    for (const o of [{ nvdApiKey: "" }, { nvdApiKey: "  " }, {}]) {
      const sleeps: number[] = [];
      const s = synth(clean);
      await verifyAdvisoriesAndToolchain([TOOL, { ...TOOL, id: "tool2", version: "2.0.0" }], opts({ cacheRoot: tmp(), transport: s.transport, ...o, sleep: async (ms) => { sleeps.push(ms); } }));
      expect(s.requests.every((q) => !("apiKey" in q.headers))).toBe(true);
      expect(sleeps).toEqual([6500]);
    }
  });

  it("the NVD key defaults to the NVD_API_KEY environment variable", async () => {
    vi.stubEnv("NVD_API_KEY", "env-key-abc");
    try {
      const s = synth(clean);
      await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
      expect(s.requests.find((q) => q.url.includes(NVD_HOST))?.headers.apiKey).toBe("env-key-abc");
      expect(s.requests.find((q) => q.url.includes(OSV_HOST))?.headers.apiKey).toBeUndefined();
    } finally { vi.stubEnv("NVD_API_KEY", ""); }
  });

  it("the request sends only package identity and version", async () => {
    const s = synth(clean);
    await verifyAdvisoriesAndToolchain([TOOL], opts({ cacheRoot: tmp(), transport: s.transport }));
    expect(JSON.parse(s.requests.find((q) => q.method === "POST")!.body!)).toEqual({ package: { ecosystem: "Go", name: "example.com/acme/tool" }, version: "1.4.2" });
    expect(s.requests.find((q) => q.method === "GET")!.url).toBe(
      `https://${NVD_HOST}/rest/json/cves/2.0?virtualMatchString=${encodeURIComponent("cpe:2.3:a:acme:tool:1.4.2")}&resultsPerPage=2000&startIndex=0`);
  });

  it("an altered result fails advisoryResultIntact", async () => {
    const r = await verifyAdvisoriesAndToolchain(scannerAdvisorySubjects(), opts({ cacheRoot: tmp(), transport: replay(load("scanners-2026-10-21.json")).transport }));
    expect(advisoryResultIntact(r)).toBe(true);
    expect(advisoryResultIntact({ ...r, summary: "VERIFIED" })).toBe(false);
    expect(advisoryResultIntact({ ...r, findings: [] })).toBe(false);
    expect(advisoryResultIntact({ ...r, tier2_secondary_nist: { ...r.tier2_secondary_nist, status: "CURRENT", oldestDataAt: at(48) } })).toBe(false);
  });
});

// ---- supplementary live check (skips only when offline) ------------------------------------------------------------

async function reachable(): Promise<boolean> {
  try {
    const res = await httpsAdvisoryTransport({ method: "POST", url: `https://${OSV_HOST}/v1/query`, body: JSON.stringify({ package: { ecosystem: "Go", name: "github.com/aquasecurity/trivy" }, version: "0.0.1" }), headers: { "content-type": "application/json" } }, 10_000);
    return res.status === 200;
  } catch { return false; }
}
const online = await reachable();
if (!online) console.warn("[advisory-verifier] SKIPPED live OSV/NVD checks: api.osv.dev is not reachable from this machine (offline). The fixture-based tests above are the required baseline.");

describe(`live OSV/NVD (supplementary; ${online ? "online" : "SKIPPED: offline"})`, () => {
  it.skipIf(!online)("the pinned scanners are checked against current data by both tiers", async () => {
    const r = await verifyAdvisoriesAndToolchain(scannerAdvisorySubjects(), { cacheRoot: tmp(), maxAgeHours: 1 });
    expect(r.tier1_frontline_provider.status).toBe("CURRENT");
    expect(r.tier2_secondary_nist.status).toBe("CURRENT");
    for (const s of r.subjects) {
      expect(s.osv.state, s.id).toBe("CHECKED");
      expect(["CHECKED", "NO_NVD_PRODUCT"], `${s.id}: ${s.nvd.reasons.join("; ")}`).toContain(s.nvd.state);
    }
    expect(["VERIFIED", "TOOLCHAIN_COMPROMISED"]).toContain(r.summary);
    expect(advisoryResultIntact(r)).toBe(true);
  }, 240_000);

  it.skipIf(!online)("every catalog OSV identity exists in its ecosystem registry at the pinned version", async () => {
    // OSV answers {} both for a clean package and for a name that does not exist, so the identity is checked at its source.
    for (const s of scannerAdvisorySubjects()) {
      const o = s.osv!;
      const url = o.ecosystem === "Go" ? `https://proxy.golang.org/${o.name.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`)}/@v/v${s.version}.info`
        : o.ecosystem === "Maven" ? `https://repo1.maven.org/maven2/${o.name.split(":")[0]!.replace(/\./g, "/")}/${o.name.split(":")[1]}/${s.version}/${o.name.split(":")[1]}-${s.version}.pom`
        : o.ecosystem === "crates.io" ? `https://crates.io/api/v1/crates/${o.name}/${s.version}`
        : null;
      expect(url, `${s.id}: no registry check for ${o.ecosystem}`).not.toBeNull();
      const res = await fetch(url!, { headers: { "user-agent": "cdas-advisory-verifier-test" }, signal: AbortSignal.timeout(20_000) });
      expect(res.status, `${s.id}: ${url}`).toBe(200);
    }
  }, 120_000);
});
