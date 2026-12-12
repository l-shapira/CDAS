/**
 * Real AdvisoryCheckResults for Stage 11 gate tests, produced by the actual verifier (verifyAdvisoriesAndToolchain) through an
 * injected transport — never hand-built objects, so every result carries a valid receipt hash and the verifier's own rules.
 *
 * - recordedScannersAdvisory: replays the OSV/NVD responses recorded live on 2026-10-21 for the pinned scanners
 *   (runner/test/fixtures/advisory/scanners-2026-10-21.json); trivy 0.76.0 is flagged CRITICAL (CVE-2026-33634).
 * - The others are SYNTHETIC responses (no network) for one condition each: clean, stale, unavailable, malformed, inconclusive.
 */
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixedClock } from "@cdas/core";
import {
  OSV_HOST,
  scannerAdvisorySubjects,
  verifyAdvisoriesAndToolchain,
  type AdvisoryCheckResult,
  type AdvisoryRequest,
  type AdvisoryResponse,
  type AdvisoryTransport,
  type AdvisoryVerifierOptions,
} from "@cdas/runner";

export const ADVISORY_T0 = "2026-10-21T15:00:00.000Z";
const later = (hours: number): string => new Date(Date.parse(ADVISORY_T0) + hours * 3600_000).toISOString();
const cacheRoot = (): string => mkdtempSync(join(tmpdir(), "cdas-s11-adv-"));
const ok = (data: unknown): AdvisoryResponse => ({ status: 200, body: JSON.stringify(data) });
const failing: AdvisoryTransport = () => Promise.reject(new Error("synthetic: network unavailable"));

/** SYNTHETIC clean answers: OSV has no advisories, NVD has no CVEs and no CPE product. */
function clean(req: AdvisoryRequest): AdvisoryResponse {
  if (req.url.startsWith(`https://${OSV_HOST}/`)) return ok({});
  return req.url.includes("/cpes/2.0")
    ? ok({ resultsPerPage: 0, startIndex: 0, totalResults: 0, products: [] })
    : ok({ resultsPerPage: 0, startIndex: 0, totalResults: 0, vulnerabilities: [] });
}
const transportOf = (h: (req: AdvisoryRequest) => AdvisoryResponse): AdvisoryTransport => async (req) => h(req);

const run = (o: Partial<AdvisoryVerifierOptions> & { cacheRoot: string }): Promise<AdvisoryCheckResult> =>
  verifyAdvisoriesAndToolchain(scannerAdvisorySubjects(), { clock: fixedClock(ADVISORY_T0), nvdApiKey: "", sleep: async () => {}, ...o });

/** SYNTHETIC: every pinned scanner checked, nothing found -> VERIFIED. */
export const syntheticCleanAdvisory = (): Promise<AdvisoryCheckResult> => run({ cacheRoot: cacheRoot(), transport: transportOf(clean) });

/** RECORDED 2026-10-21 OSV/NVD responses for the pinned scanners -> TOOLCHAIN_COMPROMISED (trivy 0.76.0, CVE-2026-33634). */
export function recordedScannersAdvisory(): Promise<AdvisoryCheckResult> {
  const file = join(import.meta.dirname, "..", "..", "runner", "test", "fixtures", "advisory", "scanners-2026-10-21.json");
  const ex = JSON.parse(readFileSync(file, "utf8")) as { method: string; url: string; body: string | null; status: number; response: string }[];
  const m = new Map(ex.map((e) => [`${e.method} ${e.url}\n${e.body ?? ""}`, e]));
  return run({
    cacheRoot: cacheRoot(),
    transport: async (req) => {
      const e = m.get(`${req.method} ${req.url}\n${req.body ?? ""}`);
      if (e === undefined) throw new Error(`no recorded exchange for ${req.method} ${req.url}`);
      return { status: e.status, body: e.response };
    },
  });
}

/** SYNTHETIC: data cached 25 h ago (beyond the 24 h maximum) and no network now -> ADVISORY_DATA_STALE. */
export async function staleAdvisory(): Promise<AdvisoryCheckResult> {
  const root = cacheRoot();
  await run({ cacheRoot: root, transport: transportOf(clean) });
  return run({ cacheRoot: root, clock: fixedClock(later(25)), transport: failing });
}

/** SYNTHETIC: offline with an empty cache -> ADVISORY_DATA_STALE (tiers UNAVAILABLE). */
export const unavailableAdvisory = (): Promise<AdvisoryCheckResult> => run({ cacheRoot: cacheRoot(), offline: true, transport: failing });

/** SYNTHETIC: OSV answers an HTML maintenance page -> ADVISORY_DATA_STALE (OSV tier MALFORMED). */
export const malformedAdvisory = (): Promise<AdvisoryCheckResult> =>
  run({ cacheRoot: cacheRoot(), transport: transportOf((q) => (q.url.startsWith(`https://${OSV_HOST}/`) ? { status: 200, body: "<html>maintenance</html>" } : clean(q))) });

/** SYNTHETIC: OSV lists an advisory with no severity anywhere -> INCONCLUSIVE. */
export const inconclusiveAdvisory = (): Promise<AdvisoryCheckResult> =>
  run({ cacheRoot: cacheRoot(), transport: transportOf((q) => (q.url.endsWith("/v1/query") ? ok({ vulns: [{ id: "GO-2026-0002", summary: "synthetic unrated advisory" }] }) : clean(q))) });
