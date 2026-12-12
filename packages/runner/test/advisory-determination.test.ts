import { testTempPath } from "../../store/test/helpers.js";
/** Reviewed NOT_AFFECTED determinations (advisory-determination.ts) and their use by the advisory verifier. */
import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fixedClock, hashJson } from "@cdas/core";
import {
  ADVISORY_DETERMINATION_SCHEMA, checkDetermination, loadDeterminations,
  type AdvisoryDetermination, type DeterminationLoad,
} from "../src/advisory-determination.js";
import { advisoryResultIntact, verifyAdvisoriesAndToolchain, type AdvisoryRequest, type AdvisoryTransport } from "../src/advisory-verifier.js";
import { scannerAdvisorySubjects } from "../src/scanner-provisioning.js";

const T0 = "2026-10-21T15:00:00.000Z";
const clock = fixedClock(T0);
const TMP = testTempPath(import.meta.url, "advisory-det-tests");
const tmp = (): string => { mkdirSync(TMP, { recursive: true }); return mkdtempSync(join(TMP, "cdas-det-")); };
const sha256 = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
// The recorded OSV answer for trivy 0.76.0 (the same fixture advisory-verifier.test.ts replays).
interface Exchange { method: string; url: string; body: string | null; status: number; response: string }
const exchanges = JSON.parse(readFileSync(join(import.meta.dirname, "fixtures", "advisory", "scanners-2026-10-21.json"), "utf8")) as Exchange[];
const trivyQuery = exchanges.find((e) => e.url.endsWith("/v1/query") && e.body !== null && e.body.includes("github.com/aquasecurity/trivy"))!;
const goVuln = (JSON.parse(trivyQuery.response) as { vulns: Record<string, unknown>[] }).vulns.find((v) => v.id === "GO-2026-4919")!;
const TRIVY = scannerAdvisorySubjects().find((s) => s.id === "cdas.supply_chain.trivy")!;

function replay(mutate?: (req: AdvisoryRequest, body: string) => string): AdvisoryTransport {
  const m = new Map(exchanges.map((e) => [`${e.method} ${e.url}\n${e.body ?? ""}`, e]));
  return async (req) => {
    const e = m.get(`${req.method} ${req.url}\n${req.body ?? ""}`);
    if (e === undefined) throw new Error(`no recorded exchange for ${req.method} ${req.url}`);
    return { status: e.status, body: mutate === undefined ? e.response : mutate(req, e.response) };
  };
}

interface Env { dir: string; evidence: string; det: AdvisoryDetermination }
/** A determinations folder laid out like packages/runner/determinations: <id>.json beside evidence/. */
function env(): Env {
  const dir = tmp();
  mkdirSync(join(dir, "evidence"));
  const evidence = join(dir, "evidence", "evidence.md");
  writeFileSync(evidence, "trivy 0.76.0 provenance evidence\n");
  const det: AdvisoryDetermination = {
    schema: ADVISORY_DETERMINATION_SCHEMA, determination_id: "trivy-0.76.0-GO-2026-4919", status: "NOT_AFFECTED",
    advisory: { id: "GO-2026-4919", source: "OSV", record_modified: String(goVuln.modified), record_sha256: hashJson(goVuln) },
    subject: { id: TRIVY.id, version: TRIVY.version, sha256: TRIVY.sha256! },
    evidence: [{ path: "evidence/evidence.md", sha256: sha256(readFileSync(evidence)) }],
    justification: "Vendor-signed immutable v0.76.0 release; GO-2026-4919 range is open-ended, vendor and NVD say 0.69.4 only.",
    signer_principal: "reviewer@example", created_at: "2026-10-21T12:00:00Z", expires_at: "2026-10-28T12:00:00Z",
  };
  return { dir, evidence, det };
}
/** Writes <id>.json; returns the JSON bytes. */
function put(e: Env, det: unknown = e.det, o: { name?: string } = {}): Buffer {
  const bytes = Buffer.from(`${JSON.stringify(det, null, 2)}
`);
  writeFileSync(join(e.dir, o.name ?? `${(det as AdvisoryDetermination).determination_id}.json`), bytes);
  return bytes;
}
const load = (e: Env): DeterminationLoad => loadDeterminations({ clock, shippedDir: e.dir });
const rejectedFor = (l: DeterminationLoad): string => l.rejected.flatMap((r) => r.reasons).join(" | ");
const verifyTrivy = async (determinations: DeterminationLoad, transport: AdvisoryTransport = replay()) =>
  verifyAdvisoriesAndToolchain([TRIVY], { clock, cacheRoot: tmp(), transport, sleep: async () => {}, determinations });

describe("the trivy subject and the OSV record used here", () => {
  it("the catalog gives trivy's binary SHA-256 and the fixture holds GO-2026-4919", () => {
    expect(TRIVY.sha256).toBe("1f889576636db0623539cb339df7d06c40ebf39e7919489eafa1160e29808f19");
    expect(goVuln.modified).toBe("2026-06-16T13:29:16.436842048Z");
  });
});

describe("a valid determination", () => {
  it("loads, and clears the trivy finding, which stays visible and marked NOT_AFFECTED", async () => {
    const e = env();
    const bytes = put(e);
    const l = load(e);
    expect(l.rejected).toEqual([]);
    expect(l.verified).toHaveLength(1);
    expect(l.verified[0]!.file_sha256).toBe(sha256(bytes));
    expect(l.verified[0]!.origin).toBe("SHIPPED");

    const r = await verifyTrivy(l);
    expect(r.findings).toHaveLength(1);
    const f = r.findings[0]!;
    expect(f).toMatchObject({ id: "CVE-2026-33634", severity: "CRITICAL", blocking: false, matched_by: ["GO-2026-4919"] });
    expect(f.determination).toEqual({ id: e.det.determination_id, status: "NOT_AFFECTED", signer: "reviewer@example", expires_at: e.det.expires_at,
      file_sha256: l.verified[0]!.file_sha256 });
    expect(r.determinations.applied).toEqual([e.det.determination_id]);
    expect(r.summary).toBe("VERIFIED");
    expect(r.reasons.join("\n")).toContain("CVE-2026-33634 is NOT_AFFECTED by the reviewed determination trivy-0.76.0-GO-2026-4919");
    expect(advisoryResultIntact(r)).toBe(true);
  });

  it("without determinations the same data is TOOLCHAIN_COMPROMISED (the finding blocks)", async () => {
    const r = await verifyTrivy({ verified: [], rejected: [] });
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
    expect(r.findings[0]).toMatchObject({ blocking: true, determination: null });
  });

});

describe("refusals: each leaves the finding blocking and is reported", () => {
  const rejects = async (e: Env, fragment: string): Promise<void> => {
    const l = load(e);
    expect(l.verified).toEqual([]);
    expect(rejectedFor(l)).toContain(fragment);
    const r = await verifyTrivy(l);
    expect(r.findings[0]).toMatchObject({ blocking: true, determination: null });
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
    expect(r.reasons.join("\n")).toContain("was not accepted");
  };

  it("file name is not <determination_id>.json", async () => { const e = env(); put(e, e.det, { name: "other.json" }); await rejects(e, "file name must be <determination_id>.json"); });
  it("expired", async () => { const e = env(); put(e, { ...e.det, created_at: "2026-10-01T00:00:00Z", expires_at: "2026-10-21T14:59:59Z" }); await rejects(e, "expired at 2026-10-21T14:59:59Z"); });
  it("validity longer than one year", async () => { const e = env(); put(e, { ...e.det, expires_at: "2027-10-22T12:00:01Z" }); await rejects(e, "validity exceeds 366 days"); });
  it("evidence file changed", async () => { const e = env(); put(e); writeFileSync(e.evidence, "edited\n"); await rejects(e, "no longer hashes to"); });
  it("evidence file missing", async () => { const e = env(); put(e, { ...e.det, evidence: [{ path: "evidence/gone.md", sha256: "0".repeat(64) }] }); await rejects(e, "does not exist"); });
});

describe("a verified determination that does not fit the finding does not apply (reported)", () => {
  const notApplied = async (e: Env, fragment: string, transport?: AdvisoryTransport): Promise<void> => {
    const l = load(e);
    expect(l.verified).toHaveLength(1);
    const r = await verifyTrivy(l, transport);
    const f = r.findings.find((x) => x.id === "CVE-2026-33634")!;
    expect(f).toMatchObject({ blocking: true, determination: null });
    expect(r.determinations.applied).toEqual([]);
    expect(r.summary).toBe("TOOLCHAIN_COMPROMISED");
    expect(r.reasons.join("\n")).toContain(`determination ${e.det.determination_id} does not apply to GO-2026-4919: `);
    expect(r.reasons.join("\n")).toContain(fragment);
  };

  it("another version", async () => { const e = env(); e.det.subject.version = "0.75.0"; put(e); await notApplied(e, "it is for version 0.75.0, not 0.76.0"); });
  it("another binary", async () => { const e = env(); e.det.subject.sha256 = "a".repeat(64); put(e); await notApplied(e, `it is for binary ${"a".repeat(64)}`); });
  it("the OSV record was modified upstream", async () => {
    const e = env(); put(e);
    await notApplied(e, "the OSV record changed (modified 2026-11-01T00:00:00Z", replay((req, body) => (req.url.endsWith("/v1/query") ? body.replace("2026-06-16T13:29:16.436842048Z", "2026-11-01T00:00:00Z") : body)));
  });
  it("the OSV record's content changed without a new modified time", async () => {
    const e = env(); put(e);
    await notApplied(e, "the OSV record's content changed", replay((req, body) => {
      if (!req.url.endsWith("/v1/query")) return body;
      const j = JSON.parse(body) as { vulns: Record<string, unknown>[] };
      const v = j.vulns.find((x) => x.id === "GO-2026-4919")!;
      v.affected = [{ ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }];
      return JSON.stringify(j);
    }));
  });
  it("NVD also matched the advisory", async () => {
    const e = env(); put(e);
    await notApplied(e, "the finding was also matched by CVE-2026-33634, NIST NVD", replay((req, body) => {
      if (!req.url.includes("virtualMatchString")) return body;
      return JSON.stringify({ resultsPerPage: 1, startIndex: 0, totalResults: 1, vulnerabilities: [{ cve: {
        id: "CVE-2026-33634", vulnStatus: "Analyzed", descriptions: [{ lang: "en", value: "x" }], metrics: {},
        configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:aquasec:trivy:0.76.0:*:*:*:*:*:*:*" }] }] }] } }] });
    }));
  });
  it("the subject's binary SHA-256 is not known", async () => {
    const e = env(); put(e);
    const r = await verifyAdvisoriesAndToolchain([{ ...TRIVY, sha256: undefined }], { clock, cacheRoot: tmp(), transport: replay(), sleep: async () => {}, determinations: load(e) });
    expect(r.findings[0]).toMatchObject({ blocking: true, determination: null });
    expect(r.reasons.join("\n")).toContain("the subject's binary SHA-256 is not known here");
  });
});

describe("checkDetermination shape", () => {
  it("lists every problem of an empty object", () => {
    expect(checkDetermination({}, new Date(T0))).toEqual([
      `schema is not ${ADVISORY_DETERMINATION_SCHEMA}`, "determination_id is missing or invalid", "status must be NOT_AFFECTED",
      "advisory must give id, source OSV, record_modified and record_sha256", "subject must give id, version and sha256",
      "evidence must list at least one absolute path with its sha256", "justification must be at least 20 characters",
      "signer_principal is missing", "created_at and expires_at must be UTC ISO timestamps"]);
  });
  it("a relative evidence path is refused", () => {
    const e = env();
    expect(checkDetermination({ ...e.det, evidence: [{ path: "evidence/evidence.md", sha256: e.det.evidence[0]!.sha256 }] }, new Date(T0)))
      .toEqual(["evidence must list at least one absolute path with its sha256"]);
  });
});
