import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { execFileSync } from "node:child_process";
import { COMPANION_IMAGES, companionArgs, DEFAULT_SANDBOX, discoverDocker, probeSandbox } from "@cdas/runner";
import { verifyCompanionMounts } from "../../runner/src/companion.js";
import {
  compileAdversaryConfig, CWE_MAP, holdCrashFindings, holdReasons, NUCLEI_TEMPLATES, nucleiTemplatesDir, OWASP_TOP10, parseNucleiJsonl,
  parseZapReport, provisionNucleiTemplates, runAdversary, summarize, validNucleiOutput, validZapReport, zapPlan, type DriverGroupResult, type OwaspFinding,
} from "../src/index.js";

const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
mkdirSync(SCRATCH, { recursive: true });

const zapAlert = (o: Record<string, unknown>) => ({ pluginid: "10037", alert: "Server Leaks X-Powered-By", riskcode: "1", confidence: "2", riskdesc: "Low (Medium)", cweid: "497",
  instances: [{ uri: "http://127.0.0.1:3000/", method: "GET", evidence: "X-Powered-By: Express" }], ...o });

describe("Stage 16a OWASP: ZAP report parsing", () => {
  it("maps verdicts from ZAP's own risk and confidence: risk 0 INFO, confidence 1 INCONCLUSIVE, 0 (false positive) INFO, else FAIL", () => {
    const f = parseZapReport(JSON.stringify({ site: [{ alerts: [
      zapAlert({}), zapAlert({ pluginid: "1", riskcode: "0" }), zapAlert({ pluginid: "2", confidence: "1" }), zapAlert({ pluginid: "3", confidence: "0" }),
    ] }] }));
    const by = Object.fromEntries(f.map((x) => [x.rule_id, x.verdict]));
    expect(by).toEqual({ "ZAP-10037": "FAIL", "ZAP-1": "INFO", "ZAP-2": "INCONCLUSIVE", "ZAP-3": "INFO" });
  });
  it("tags each alert with its OWASP Top 10 category and STRIDE from the CWE table; evidence is kept", () => {
    const [f] = parseZapReport(JSON.stringify({ site: [{ alerts: [zapAlert({})] }] }));
    expect(f).toMatchObject({ tool: "zap", cwe: 497, owasp: "A01", stride: ["I"], url: "http://127.0.0.1:3000/", evidence: "X-Powered-By: Express" });
    const [csrf] = parseZapReport(JSON.stringify({ site: [{ alerts: [zapAlert({ pluginid: "10202", cweid: "352" })] }] }));
    expect(csrf!.stride).toEqual(["S", "T"]);
  });
  it("an unknown CWE keeps the finding with no category (never dropped); unreadable input gives no findings", () => {
    const [f] = parseZapReport(JSON.stringify({ site: [{ alerts: [zapAlert({ cweid: "-1" })] }] }));
    expect(f).toMatchObject({ cwe: null, owasp: null, stride: [], verdict: "FAIL" });
    expect(parseZapReport("not json")).toEqual([]);
  });
});

describe("Stage 16a OWASP: Nuclei JSONL parsing", () => {
  const line = (o: Record<string, unknown>) => JSON.stringify({ "template-id": "laravel-env", "matched-at": "http://127.0.0.1:3000/.env", request: "GET /.env HTTP/1.1",
    info: { name: "Laravel env", severity: "high", tags: ["exposure", "laravel"], classification: { "cwe-id": ["cwe-200"] } }, ...o });
  it("severity decides: info INFO, unknown INCONCLUSIVE, anything else FAIL; malformed lines are skipped", () => {
    const f = parseNucleiJsonl([line({}), "garbage", line({ "template-id": "a", info: { severity: "info", tags: [] } }), line({ "template-id": "b", info: { severity: "unknown", tags: [] } })].join("\n"));
    expect(f.map((x) => [x.rule_id, x.verdict])).toEqual([["NUCLEI-a", "INFO"], ["NUCLEI-b", "INCONCLUSIVE"], ["NUCLEI-laravel-env", "FAIL"]]);
  });
  it("uses the CWE when present, else the first matching tag", () => {
    expect(parseNucleiJsonl(line({}))[0]).toMatchObject({ cwe: 200, owasp: "A01", stride: ["I"], method: "GET" });
    expect(parseNucleiJsonl(line({ info: { severity: "high", tags: "default-login,x" } }))[0]).toMatchObject({ cwe: null, owasp: "A07", stride: ["S"] });
  });
});

describe("Stage 16a OWASP: tables and plan", () => {
  it("every CWE row names a real OWASP 2021 category", () => {
    for (const [cwe, row] of Object.entries(CWE_MAP)) expect(OWASP_TOP10[row.owasp], `CWE-${cwe}`).toBeDefined();
  });
  it("the ZAP plan seeds every declared request once (path params, query, JSON body), then spiders, scans passively and actively, and reports", () => {
    const l = compileAdversaryConfig({
      schema: "cdas.adversary_config.v1", target: { start: ["node", "s.js"], port: 4000, ready_path: "/h" }, principals: { a: { kind: "unauthenticated", headers: {} } },
      requests: [
        { id: "r1", method: "GET", path: "/items/{id}", path_params: { id: 7 }, query: { q: "x y" }, principal: "a", effect: "read" },
        { id: "r2", method: "GET", path: "/items/{id}", path_params: { id: 7 }, query: { q: "x y" }, principal: "a", effect: "read" },
        { id: "r3", method: "POST", path: "/buy", body: { sku: "A" }, principal: "a", effect: "write" },
      ],
    }, ".cdas/adversary.json", null);
    const plan = JSON.parse(zapPlan(l.config!)) as { jobs: { type: string; requests?: unknown[] }[] };
    expect(plan.jobs.map((j) => j.type)).toEqual(["requestor", "spider", "passiveScan-wait", "activeScan", "passiveScan-wait", "report"]);
    expect(plan.jobs[0]!.requests).toEqual([
      { url: "http://127.0.0.1:4000/items/7?q=x%20y", method: "GET" },
      { url: "http://127.0.0.1:4000/buy", method: "POST", data: "{\"sku\":\"A\"}", headers: ["Content-Type: application/json"] },
    ]);
  });
  it("summary counts FAIL findings only, per OWASP and STRIDE category", () => {
    const f = (verdict: OwaspFinding["verdict"], owasp: string, stride: OwaspFinding["stride"]): OwaspFinding =>
      ({ tool: "zap", rule_id: "x", name: "", cwe: null, owasp, stride, verdict, rating: "", method: "GET", url: "", evidence: "", why: "" });
    expect(summarize([f("FAIL", "A05", ["I"]), f("FAIL", "A01", ["E", "I"]), f("INFO", "A05", ["I"]), f("INCONCLUSIVE", "A03", ["T"])]))
      .toEqual({ fail: 2, inconclusive: 1, info: 1, owasp: { A05: 1, A01: 1 }, stride: { I: 2, E: 1 } });
  });
});

describe("Stage 16a companions: containment", () => {
  it("a companion joins only the target's network namespace, from a pinned digest, read-only, no capabilities, never pulled, non-root", () => {
    const a = companionArgs("cdas-target", "cdas-companion-x", { id: "zap", argv: ["-cmd"], mounts: [{ source: "E:\\out", target: "/zap/wrk", mode: "rw" }], tmpfs: ["/tmp"],
      memory_mb: 512, cpus: 1, pids: 64, timeoutMs: 1000, maxOutputBytes: 1000 });
    const s = a.join(" ");
    expect(s).toContain("--network container:cdas-target");
    for (const x of ["--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--pull never", "--user 1000:1000"]) expect(s).toContain(x);
    expect(a).toContain(COMPANION_IMAGES.zap.image);
    expect(COMPANION_IMAGES.zap.image).toMatch(/@sha256:[0-9a-f]{64}$/);
    expect(COMPANION_IMAGES.nuclei.image).toMatch(/@sha256:[0-9a-f]{64}$/);
    expect(a.filter((x) => x.startsWith("--network"))).toEqual(["--network"]);
  });
  it("requires Docker's inspected bind set to exactly match source, target, and access; image volumes remain allowed", () => {
    const expected = [{ source: "C:\\cdas\\cache\\templates", target: "/templates", mode: "ro" as const }, { source: "C:\\cdas\\scratch\\nuclei", target: "/out", mode: "rw" as const }];
    const actual = JSON.stringify([
      { Type: "bind", Source: expected[0]!.source, Destination: "/templates", RW: false },
      { Type: "bind", Source: expected[1]!.source, Destination: "/out", RW: true },
      { Type: "volume", Source: "generated", Destination: "/data", RW: true },
    ]);
    expect(verifyCompanionMounts(actual, expected)).toBe(true);
    expect(verifyCompanionMounts(JSON.stringify([{ Type: "bind", Source: "C:\\wrong", Destination: "/templates", RW: false }, { Type: "bind", Source: expected[1]!.source, Destination: "/out", RW: true }]), expected)).toBe(false);
    expect(verifyCompanionMounts(JSON.stringify([{ Type: "bind", Source: expected[0]!.source, Destination: "/templates", RW: true }, { Type: "bind", Source: expected[1]!.source, Destination: "/out", RW: true }]), expected)).toBe(false);
    expect(verifyCompanionMounts("not json", expected)).toBe(false);
  });
});

describe("Stage 16a OWASP output completion checks", () => {
  it("accepts only a structurally valid ZAP traditional-JSON report", () => {
    expect(validZapReport(JSON.stringify({ site: [{ alerts: [] }] }))).toBe(true);
    expect(validZapReport("{}" )).toBe(false);
    expect(validZapReport(JSON.stringify({ site: [{ alerts: "not-an-array" }] }))).toBe(false);
    expect(validZapReport("not json")).toBe(false);
  });
  it("accepts empty Nuclei JSONL as no matches but rejects malformed records", () => {
    expect(validNucleiOutput("\n")).toBe(true);
    expect(validNucleiOutput(JSON.stringify({ "template-id": "x" }) + "\n")).toBe(true);
    expect(validNucleiOutput("not json\n")).toBe(false);
  });
});

describe("Stage 16a hold: crashes under the scan", () => {
  const exit = (killed: boolean) => ({ observed_at: "hold", phase: "restart" as const, exit_code: 1, signal: null, killed_by_cdas: killed, uptime_ms: 5, stderr_tail: "TypeError: Invalid URL",
    stderr_bytes: 22, stderr_markers: ["TypeError: Invalid URL"], oom_kill_delta: null, oom_source: "" });
  const group = (o: Partial<DriverGroupResult>): DriverGroupResult => ({ id: "hold:companions", started: true, start_log: "", restarts: 0, reset_ok: true, steps: [], exits: [], ...o });
  it("every exit CDAS did not cause is a Denial-of-service FAIL with the exit evidence", () => {
    const f = holdCrashFindings(group({ exits: [exit(false), exit(true), exit(false)], hold: { released: true, target_exited: true, restarts: 2, restart_failed: false } }));
    expect(f).toHaveLength(2);
    expect(f[0]).toMatchObject({ tool: "cdas", verdict: "FAIL", stride: ["D"], cwe: 248, owasp: "A04" });
    expect(f[0]!.evidence).toContain("Invalid URL");
  });
  it("coverage is reported incomplete when the target stayed down or the hold result is missing; a clean hold adds nothing", () => {
    expect(holdReasons(group({ hold: { released: true, target_exited: false, restarts: 0, restart_failed: false } }))).toEqual([]);
    expect(holdReasons(group({ hold: { released: false, target_exited: true, restarts: 5, restart_failed: false } }))[0]).toContain("after 5 restarts");
    expect(holdReasons(group({ hold: { released: false, target_exited: true, restarts: 1, restart_failed: true } }))[0]).toContain("could not be restarted");
    expect(holdReasons(undefined)[0]).toContain("not reported");
  });
});

describe("Stage 16a nuclei-templates pin", () => {
  it("keeps HTTP templates and the licence only; third-party-only directories are excluded", () => {
    expect(NUCLEI_TEMPLATES.keep("http/exposures/configs/laravel-env.yaml")).toBe(true);
    expect(NUCLEI_TEMPLATES.keep("LICENSE.md")).toBe(true);
    for (const r of ["http/osint/x.yaml", "http/token-spray/x.yaml", "http/credential-stuffing/x.yaml", "code/x.yaml", "javascript/x.yaml", "http/x.md"]) expect(NUCLEI_TEMPLATES.keep(r), r).toBe(false);
    expect(NUCLEI_TEMPLATES.tree_sha256).toMatch(/^[0-9a-f]{64}$/);
  });
  it("a download that fails or does not match the pin keeps nothing and says why", async () => {
    const cache = mkdtempSync(join(SCRATCH, "tpl-"));
    expect(nucleiTemplatesDir(cache)).toBeNull();
    expect(await provisionNucleiTemplates(cache, () => Promise.reject(new Error("offline")))).toContain("download failed: offline");
    const fake = gzipSync(Buffer.alloc(1024));
    expect(await provisionNucleiTemplates(cache, () => Promise.resolve(fake))).toContain("did not match the pinned tree digest");
    expect(existsSync(join(cache, "nuclei-templates", NUCLEI_TEMPLATES.commit))).toBe(false);
  });
});

/* ------------------------------------------------------------------ live (Docker + pinned images + templates) */
const NODE_IMAGE = "node@sha256:52dd743dc3b494cba5bc8c13507ac984507addb8a087c626dc98dcffa53133d4";
const TEMPLATE_CACHE = testTempPath(import.meta.url, "stride15\\cache");
const probe = await probeSandbox({ ...DEFAULT_SANDBOX, image: NODE_IMAGE });
const haveImage = (img: string): boolean => { try { execFileSync(discoverDocker().bin, ["image", "inspect", img], { stdio: "ignore" }); return true; } catch { return false; } };
const imagesAvailable = haveImage(COMPANION_IMAGES.zap.image) && haveImage(COMPANION_IMAGES.nuclei.image);
const provisionReason = process.env.CDAS_INTEGRATION === "1" && probe.available && imagesAvailable
  ? await provisionNucleiTemplates(TEMPLATE_CACHE, async (url) => {
    const response = await fetch(url, { signal: AbortSignal.timeout(180_000) });
    if (!response.ok) throw new Error(`HTTP ${response.status} downloading pinned nuclei templates`);
    return Buffer.from(await response.arrayBuffer());
  })
  : null;
const live = probe.available && imagesAvailable && nucleiTemplatesDir(TEMPLATE_CACHE) !== null;
if (!live) console.warn(`STAGE 16a LIVE OWASP TEST SKIPPED: ${!probe.available ? "Docker sandbox unavailable" : !imagesAvailable ? "pinned ZAP/Nuclei image missing" : provisionReason ?? `verified templates missing in ${TEMPLATE_CACHE}`}`);

/** A service with planted flaws: version headers, a weak cookie, an exposed .env and an uncaught URL-parse crash. */
const PLANTED = `'use strict';
const http = require('http');
http.createServer((req, res) => {
  res.setHeader('X-Powered-By', 'Express 4.17.1');
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/health') return res.end('ok');
  if (url.pathname === '/') { res.setHeader('Content-Type', 'text/html'); res.setHeader('Set-Cookie', 'sid=abc; Path=/'); return res.end('<html><body><a href="/api/report?id=1">r</a></body></html>'); }
  if (url.pathname === '/.env') { res.setHeader('Content-Type', 'text/plain'); return res.end('DB_PASSWORD=hunter2\\nAPP_KEY=base64:abc\\n'); }
  if (url.pathname === '/api/report') { res.setHeader('Content-Type', 'application/json'); return res.end('{"paid":true}'); }
  res.statusCode = 404; res.end('not found');
}).listen(3000, '127.0.0.1');
`;

describe("Stage 16a live: ZAP and Nuclei against the held target", () => {
  it.skipIf(!live)("finds the planted flaws with OWASP and STRIDE tags, reports the crash as Denial of service, and leaves no companion behind", async () => {
    const root = mkdtempSync(join(SCRATCH, "owasp-"));
    mkdirSync(join(root, ".cdas"));
    writeFileSync(join(root, "server.js"), PLANTED);
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "planted", version: "1.0.0", private: true }));
    writeFileSync(join(root, ".cdas", "sandbox.json"), JSON.stringify({ schema: "cdas.sandbox_config.v1" }));
    writeFileSync(join(root, ".cdas", "adversary.json"), JSON.stringify({
      schema: "cdas.adversary_config.v1", target: { start: ["node", "server.js"], port: 3000, ready_path: "/health", startup_timeout_ms: 10000, request_timeout_ms: 4000 },
      principals: { anon: { kind: "unauthenticated", headers: {} } },
      requests: [{ id: "home", method: "GET", path: "/", principal: "anon", effect: "read", expect_status: [200] }],
    }));
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: ["BASELINE"], owasp: { cacheRoot: TEMPLATE_CACHE } });
    expect(r.status).toBe("PERFORMED");
    const o = r.owasp!;
    expect(o.tools.map((t) => [t.id, t.cleanup_verified])).toEqual([["zap", true], ["nuclei", true]]);
    expect(o.templates.status).toBe("VERIFIED");
    const fails = o.findings.filter((f) => f.verdict === "FAIL");
    expect(fails.some((f) => f.tool === "nuclei" && f.url.endsWith("/.env") && f.stride.includes("I"))).toBe(true);
    expect(fails.some((f) => f.rule_id === "ZAP-10037" && f.stride.includes("I"))).toBe(true);
    expect(fails.some((f) => f.rule_id === "CDAS-TARGET-CRASH-UNDER-SCAN" && f.stride.includes("D"))).toBe(true);
    const left = execFileSync(discoverDocker().bin, ["ps", "-a", "--filter", `name=cdas-companion-${process.pid}-`, "--format", "{{.Names}}"], { encoding: "utf8" }).trim();
    expect(left).toBe("");
  }, 3_600_000);
});
