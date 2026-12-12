import { describe, expect, it } from "vitest";
import { runBoundaryRules, runInventory, type BoundaryFinding, type BoundaryRules } from "@cdas/repo-intel";
import { tempDir, write } from "../../store/test/helpers.js";
import { bindSource, joinCoverage, loadAdversaryConfig, previewCases, TOKEN_NOT_JWT, type AdversaryResult, type CaseResult, type Verdict } from "../src/index.js";

/**
 * Stage 9c coverage gates (C1-C16): the real static inventory of a small Express fixture joined with the real generated case list,
 * verdicts assigned by the test (the join never executes anything).
 */
const SERVER = `'use strict';
const express = require('express');
const app = express();
app.get('/health', (req, res) => res.json({ ok: true }));
app.get('/items/new', (req, res) => res.json({ form: true }));
app.get('/items/:id', (req, res) => res.json({ id: req.params.id }));
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = req.headers['stripe-signature'];
  if (!sig) return res.status(400).end();
  res.json({ received: true });
});
app.post('/webhooks/plain', (req, res) => res.json({ received: true }));
app.all('/any', (req, res) => res.json({ any: true }));
app.listen(3480, '127.0.0.1');
`;

/** C16 attribution fixture: line numbers are asserted by the tests. */
const OUTBOUND = `const express = require('express');
const https = require('https');
const app = express();
const sharedAgent = new https.Agent({ rejectUnauthorized: false });
function insecureGet(u) { return https.get(u, { rejectUnauthorized: false }); }
exports.libGet = function (u) { return https.get(u, { rejectUnauthorized: false, agent: sharedAgent }); };
app.get('/direct', (req, res) => { https.get('https://api.example.com', { rejectUnauthorized: false }); res.end(); });
function relay(u) { return insecureGet(u); }
app.get('/shared-a', (req, res) => { insecureGet('https://a.example.com'); res.end(); });
app.get('/shared-b', (req, res) => { relay('https://b.example.com'); res.end(); });
app.get('/clean', (req, res) => res.end());
app.post('/upload', (req, res) => { const b = Buffer.alloc(Number(req.body.size)); res.json({ n: b.length }); });
const ext = require('external-sizer');
function scratch() { return Buffer.alloc(ext.size()); }
module.exports.scratch = scratch;
`;

type Cfg = Record<string, unknown> & { requests: Record<string, unknown>[]; not_webhooks?: unknown[]; webhooks?: unknown[] };
const r = (id: string, method: string, path: string, principal: string, allowed: string[], extra: Record<string, unknown> = {}): Record<string, unknown> =>
  ({ id, method, path, principal, effect: "read", allowed_principals: allowed, expect_status: [200], ...extra });
const baseConfig = (): Cfg => ({
  schema: "cdas.adversary_config.v1",
  target: { start: ["node", "server.js"], port: 3480, ready_path: "/health" },
  principals: {
    anon: { kind: "unauthenticated", headers: {} },
    alice: { kind: "user", headers: { Authorization: "Bearer alice-token" }, credential: { in: "header", name: "Authorization" } },
  },
  requests: [
    r("health", "GET", "/health", "anon", ["anon", "alice"]),
    r("item", "GET", "/items/{id}", "alice", ["alice"], { path_params: { id: 7 } }),
    r("item_new", "GET", "/items/new", "alice", ["alice"]),
    r("stripe", "POST", "/webhooks/stripe", "anon", ["anon"], { body: { type: "charge.succeeded", data: { id: "ch_1" } } }),
    r("any_get", "GET", "/any", "alice", ["alice"]),
  ],
  webhooks: [{ id: "stripe_hook", request: "stripe", scheme: { kind: "stripe" }, secret: "whsec_test_secret" }],
});

function fixture(cfg: Cfg, extra: Record<string, string> = {}): string {
  const root = tempDir("coverage");
  write(root, {
    "server.js": SERVER,
    "package.json": JSON.stringify({ name: "coverage-fixture", version: "1.0.0", private: true, dependencies: { express: "4.21.2" } }),
    ".cdas/adversary.json": JSON.stringify(cfg, null, 2),
    ...extra,
  });
  return root;
}

/** Join with every generated case given `verdict(c)` (default PASS); `patch` edits the result, `boundaryPatch` the static boundary report. */
function join(root: string, verdict: (c: CaseResult) => Verdict = () => "PASS", patch: (res: AdversaryResult) => void = () => {},
  boundaryPatch: (b: BoundaryRules) => BoundaryRules | null = (b) => b) {
  const { inventory, binding } = runInventory(root);
  const boundary = boundaryPatch(runBoundaryRules(root).report);
  const p = previewCases({ root });
  const load = loadAdversaryConfig(root);
  if (load.config === null) throw new Error(`fixture declaration did not load: ${load.problems.join("; ")}`);
  const res = {
    status: "PERFORMED", admissible: true, reasons: [], config: p.config, selection: p.selection, truncated: p.truncated, subject_hash: p.subject_hash,
    cases: p.cases.map((c) => ({ ...c, verdict: "PASS" as Verdict, reasons: [], evidence: null })),
    skipped_mutations: p.skipped_mutations,
  } as unknown as AdversaryResult;
  res.cases = res.cases.map((c) => ({ ...c, verdict: verdict(c) }));
  patch(res);
  return { cov: joinCoverage(inventory, binding, res, bindSource(root, [], load.file_sha256), load.config, boundary), inventory, res };
}
type Cov = ReturnType<typeof join>["cov"];
const ep = (cov: Cov, method: string, path: string) => {
  const e = cov.endpoints.find((x) => x.method?.toUpperCase() === method && x.path === path);
  if (e === undefined) throw new Error(`no endpoint ${method} ${path}: ${cov.endpoints.map((x) => `${x.method} ${x.path}`).join(", ")}`);
  return e;
};
const has = (xs: readonly string[], prefix: string): boolean => xs.some((x) => x.startsWith(prefix));
const finding = (o: Partial<BoundaryFinding> & Pick<BoundaryFinding, "rule_id" | "family" | "language">): BoundaryFinding => ({
  finding_id: `BND-${o.rule_id}`, status: "STATICALLY_CONFIRMED", origin_class: "production", location: { path: "server.js", line: 14, column: 1, symbol: null },
  construct: "x", message: "injected by the test", endpoint_ids: [], consumer_ids: [], attribution: { basis: "NONE", unattributed: [] }, trace: null, ...o,
});
const addFindings = (...fs: BoundaryFinding[]) => (b: BoundaryRules): BoundaryRules => ({ ...b, findings: [...b.findings, ...fs] });

describe("Stage 9c endpoint coverage join", () => {
  it("discovers the fixture's endpoints and assigns each declared request to the most literal route (C11)", () => {
    const { cov } = join(fixture(baseConfig()));
    expect(ep(cov, "GET", "/items/new").matched_requests).toEqual(["item_new"]);
    expect(ep(cov, "GET", "/items/:id").matched_requests).toEqual(["item"]);
    expect(ep(cov, "POST", "/webhooks/stripe").matched_requests).toEqual(["stripe"]);
    expect(cov.declared_undiscovered).toEqual([]);
    expect(cov.declared_ambiguous).toEqual([]);
    expect(ep(cov, "GET", "/health").complete).toBe(true);
    expect(ep(cov, "GET", "/health").security.status).toBe("PASS");
  });

  it("counts a FAIL case as decisive coverage and reports it as a security FAIL, never a pass", () => {
    const { cov } = join(fixture(baseConfig()), (c) => (c.judged_request_id === "health" && c.family === "METHOD" ? "FAIL" : "PASS"));
    const h = ep(cov, "GET", "/health");
    expect(h.complete).toBe(true);
    expect(h.security.status).toBe("FAIL");
    expect(h.security.fail_case_ids.length).toBeGreaterThan(0);
    expect(cov.counts.security_fail).toBe(1);
  });

  it("never counts INCONCLUSIVE, NOT_PERFORMED or missing cases as covered", () => {
    const inc = join(fixture(baseConfig()), (c) => (c.judged_request_id === "health" && c.family === "BASELINE" ? "INCONCLUSIVE" : "PASS")).cov;
    expect(ep(inc, "GET", "/health").complete).toBe(false);
    expect(has(ep(inc, "GET", "/health").sets.tested.gaps, "BASELINE_INCONCLUSIVE:")).toBe(true);
    expect(ep(inc, "GET", "/health").security.status).toBe("INCOMPLETE");
    const np = join(fixture(baseConfig()), (c) => (c.judged_request_id === "health" && c.family === "METHOD" ? "NOT_PERFORMED" : "PASS")).cov;
    expect(has(ep(np, "GET", "/health").sets.adversarially_tested.gaps, "METHOD_NOT_PERFORMED:")).toBe(true);
    const gone = join(fixture(baseConfig()), undefined, (res) => { res.cases = res.cases.filter((c) => !(c.judged_request_id === "health" && c.family === "METHOD")); }).cov;
    expect(ep(gone, "GET", "/health").sets.adversarially_tested.gaps).toContain("FAMILY_MISSING:METHOD:health");
    expect(gone.gate.complete_endpoint_verification).toBe(false);
  });

  it("C14: the non-JWT TOKEN record needs a decisive CREDENTIAL case and never satisfies authorization by itself", () => {
    const root = fixture(baseConfig());
    const base = join(root).cov;
    const item = ep(base, "GET", "/items/:id");
    expect(has(item.sets.authorization_tested.gaps, "TOKEN_NA_UNBACKED:")).toBe(false);
    const noCred = join(root, (c) => (c.judged_request_id === "item" && c.family === "CREDENTIAL" ? "INCONCLUSIVE" : "PASS")).cov;
    for (const k of ["authorization_tested", "adversarially_tested"] as const)
      expect(ep(noCred, "GET", "/items/:id").sets[k].gaps).toContain("TOKEN_NA_UNBACKED:item: no decisive CREDENTIAL case backs the non-JWT record");
    const tokenOnly = join(root, undefined, (res) => {
      res.cases = res.cases.filter((c) => !(c.judged_request_id === "item" && ["IDENTITY", "AUTHORITY", "TOKEN"].includes(c.family)));
      res.skipped_mutations = res.skipped_mutations.filter((s) => s.request_id !== "item" || !["IDENTITY", "AUTHORITY", "TOKEN"].includes(s.family) || s.reason === TOKEN_NOT_JWT);
    }).cov;
    expect(tokenOnly.endpoints.length).toBeGreaterThan(0);
    expect(ep(tokenOnly, "GET", "/items/:id").sets.authorization_tested.gaps).toContain("AUTHZ_NO_CASES:item");
  });

  it("blocks on an undiscovered or ambiguous declared request and notes untested methods of a method-ALL route", () => {
    const cfg = baseConfig();
    cfg.requests.push(r("ghost", "GET", "/ghost", "anon", ["anon", "alice"]), r("tie", "GET", "/a/c/b", "anon", ["anon", "alice"]));
    const server = SERVER.replace("app.listen", "app.get('/a/:x/b', (req, res) => res.end());\napp.get('/a/c/:y', (req, res) => res.end());\napp.listen");
    const { cov } = join(fixture(cfg, { "server.js": server }));
    expect(cov.declared_undiscovered.map((d) => d.request_id)).toEqual(["ghost"]);
    expect(cov.declared_ambiguous.map((d) => d.request_id)).toEqual(["tie"]);
    expect(cov.declared_ambiguous[0]!.candidates).toHaveLength(2);
    expect(has(cov.gate.endpoint_blockers, "DECLARED_UNDISCOVERED:ghost")).toBe(true);
    expect(has(cov.gate.endpoint_blockers, "DECLARED_AMBIGUOUS:tie")).toBe(true);
    expect(ep(cov, "ALL", "/any").notes).toContain("METHOD_ALL: only GET tested; other methods were not tested");
  });

  it("attributes a request that matches only a test-origin route there, notes it, and never gates on it", () => {
    const cfg = baseConfig();
    cfg.requests.push(r("testonly", "GET", "/testonly", "anon", ["anon", "alice"]));
    const testRoutes = "const express = require('express');\nconst app = express();\napp.get('/testonly', (req, res) => res.end());\nmodule.exports = app;\n";
    const { cov } = join(fixture(cfg, { "test/routes.test.js": testRoutes }), (c) => (c.judged_request_id === "testonly" ? "INCONCLUSIVE" : "PASS"));
    const t = ep(cov, "GET", "/testonly");
    expect(t.origin).toBe("test");
    expect(t.gating).toBe(false);
    expect(t.matched_requests).toEqual(["testonly"]);
    expect(t.notes).toContain("TEST_ORIGIN: registered in a test-classified file; listed, never gates");
    expect(cov.declared_undiscovered).toEqual([]);
    expect(cov.gate.endpoint_blockers.some((b) => b.includes(t.endpoint_id))).toBe(false);
  });

  it("C8/C10/C12: rejects stale, unknown and contradicted exclusions, accepts an evidenced one, and '*' is no method wildcard", () => {
    const first = join(fixture(baseConfig())).cov;
    const plain = ep(first, "POST", "/webhooks/plain").endpoint_id;
    const stripe = ep(first, "POST", "/webhooks/stripe").endpoint_id;
    const ex = (endpoint: string, method: string, path: string) => ({ endpoint, method, path, reason: "internal callback, not a webhook", evidence: "server.js:22" });
    const star = baseConfig();
    star.not_webhooks = [ex(plain, "*", "/webhooks/plain"), ex("EP-0000000000000000", "POST", "/nowhere"), ex(stripe, "POST", "/webhooks/stripe")];
    const rej = join(fixture(star)).cov;
    expect(rej.exclusions.map((x) => x.status).sort()).toEqual(["REJECTED_CONTRADICTED", "REJECTED_STALE", "REJECTED_UNKNOWN_ENDPOINT"]);
    expect(rej.webhooks.find((w) => w.endpoint_id === plain)!.status).toBe("EXCLUSION_REJECTED");
    expect(rej.gate.complete_webhook_verification).toBe(false);
    expect(has(rej.gate.webhook_blockers, "REJECTED_STALE:")).toBe(true);
    const ok = baseConfig();
    ok.not_webhooks = [ex(plain, "POST", "/webhooks/plain")];
    const acc = join(fixture(ok)).cov;
    expect(acc.exclusions.map((x) => x.status)).toEqual(["ACCEPTED"]);
    expect(acc.webhooks.find((w) => w.endpoint_id === plain)!.status).toBe("NOT_APPLICABLE");
    expect(acc.gate.webhook_blockers.some((b) => b.includes(plain))).toBe(false);
  });

  it("C9: DOCUMENTED is reported only, and undiscovered documented operations are listed as discrepancies", () => {
    const openapi = JSON.stringify({ openapi: "3.0.3", info: { title: "t", version: "1" }, paths: { "/health": { get: { responses: { 200: { description: "ok" } } } }, "/ghost": { get: { responses: { 200: { description: "ok" } } } } } });
    const { cov } = join(fixture(baseConfig(), { "openapi.json": openapi }));
    expect(ep(cov, "GET", "/health").sets.documented.in).toBe(true);
    expect(ep(cov, "GET", "/items/new").sets.documented.in).toBe(false);
    expect(ep(cov, "GET", "/items/new").sets.documented.gaps[0]).toMatch(/^NOT_DOCUMENTED/);
    expect(has(cov.gate.endpoint_blockers, "ENDPOINT_NOT_COVERED:" + ep(cov, "GET", "/health").endpoint_id)).toBe(false);
    expect(cov.documentation_discrepancies.length).toBeGreaterThan(0);
    expect(JSON.stringify(cov.documentation_discrepancies)).toContain("/ghost");
  });

  it("blocks the whole join on a subject mismatch, a restricted selection, truncation and an inadmissible run", () => {
    const root = fixture(baseConfig());
    const cases: [string, (res: AdversaryResult) => void][] = [
      ["SUBJECT_MISMATCH:", (res) => { res.subject_hash = "0".repeat(64); }],
      ["SELECTION_RESTRICTED:", (res) => { res.selection = { ...res.selection, request_ids: ["health"] }; }],
      ["CASES_TRUNCATED:", (res) => { res.truncated = { generated: 10, kept: 5 } as AdversaryResult["truncated"]; }],
      ["ADVERSARY_NOT_ADMISSIBLE:", (res) => { res.admissible = false; }],
    ];
    for (const [blocker, patch] of cases) {
      const { cov } = join(root, undefined, patch);
      expect(has(cov.gate.endpoint_blockers, blocker), blocker).toBe(true);
      expect(has(cov.gate.webhook_blockers, blocker), blocker).toBe(true);
      expect(ep(cov, "GET", "/health").complete, blocker).toBe(false);
    }
  });
});

describe("Stage 9c transport / buffer applicability (C16)", () => {
  it("keeps the run-wide transport / buffer records as non-blocking global diagnostics", () => {
    const { cov } = join(fixture(baseConfig()));
    expect(cov.global_diagnostics.filter((d) => d.source === "RUN").map((d) => d.family).sort()).toEqual(["BUFFER", "TRANSPORT"]);
    expect(cov.unattributed_skips.some((s) => s.request_id === "transport" || s.request_id === "buffer")).toBe(false);
    expect(has(cov.gate.endpoint_blockers, "UNRESOLVED_SKIP:")).toBe(false);
    expect(ep(cov, "GET", "/health").complete).toBe(true);
  });

  it("makes the buffer boundary of a raw-body route a NOT_PERFORMED gap until a json_lengths / binary_formats entry names its request", () => {
    const { cov } = join(fixture(baseConfig()));
    const s = ep(cov, "POST", "/webhooks/stripe");
    expect(s.sets.adversarially_tested.gaps.filter((g) => g.startsWith("BUFFER_NOT_PERFORMED:"))).toEqual([
      `BUFFER_NOT_PERFORMED:${s.endpoint_id}: the buffer boundary applies (raw body parser on the route (express.raw())), and no binary_formats or json_lengths entry names a request of this endpoint`]);
    expect(has(ep(cov, "GET", "/health").sets.adversarially_tested.gaps, "BUFFER_NOT_PERFORMED:")).toBe(false);
    const cfg = baseConfig();
    cfg.requests[3] = r("stripe", "POST", "/webhooks/stripe", "anon", ["anon"], { body: { type: "charge.succeeded", data: { id: "ch_1" }, count: 1, items: [1] } });
    cfg.json_lengths = [{ request: "stripe", count_pointer: "/count", of_pointer: "/items", max: 10 }];
    const decl = join(fixture(cfg)).cov;
    expect(has(ep(decl, "POST", "/webhooks/stripe").sets.adversarially_tested.gaps, "BUFFER_NOT_PERFORMED:")).toBe(false);
  });

  it("makes production native buffer-boundary code applicable to every production endpoint, never to test-origin ones", () => {
    const cpp = finding({ rule_id: "CDAS-CPP-GETS-CALL", family: "BUFFER", language: "cpp", location: { path: "native/parse.cpp", line: 3, column: 1, symbol: null } });
    const testRoutes = "const express = require('express');\nconst app = express();\napp.get('/testonly', (req, res) => res.end());\nmodule.exports = app;\n";
    const { cov } = join(fixture(baseConfig(), { "test/routes.test.js": testRoutes }), undefined, undefined, addFindings(cpp));
    for (const e of cov.endpoints.filter((x) => x.origin === "production"))
      expect(e.sets.adversarially_tested.gaps.some((g) => g.startsWith("BUFFER_NOT_PERFORMED:") && g.includes("native buffer-boundary code (CDAS-CPP-GETS-CALL at native/parse.cpp:3)")), e.path!).toBe(true);
    expect(has(ep(cov, "GET", "/testonly").sets.adversarially_tested.gaps, "BUFFER_NOT_PERFORMED:")).toBe(false);
    const testCpp = join(fixture(baseConfig()), undefined, undefined, addFindings({ ...cpp, origin_class: "test" })).cov;
    expect(ep(testCpp, "GET", "/health").complete).toBe(true);
  });

  it("assigns a static transport finding to its attributed endpoint only; an unattributed one stays a diagnostic", () => {
    const first = join(fixture(baseConfig())).cov;
    const health = ep(first, "GET", "/health").endpoint_id;
    const cookie = finding({ rule_id: "CDAS-NODE-COOKIE-INSECURE", family: "TRANSPORT", language: "node", endpoint_ids: [health] });
    const tls = finding({ rule_id: "CDAS-NODE-TLS-REJECT-UNAUTHORIZED", family: "TRANSPORT", language: "node" });
    const { cov } = join(fixture(baseConfig()), undefined, undefined, addFindings(cookie, tls));
    expect(ep(cov, "GET", "/health").sets.adversarially_tested.gaps).toEqual([
      `TRANSPORT_NOT_PERFORMED:${health}: CDAS-NODE-COOKIE-INSECURE at server.js:14 applies, and no transport block is declared`]);
    expect(has(ep(cov, "GET", "/items/new").sets.adversarially_tested.gaps, "TRANSPORT_NOT_PERFORMED:")).toBe(false);
    expect(cov.global_diagnostics.some((d) => d.source === "STATIC" && d.detail.startsWith("CDAS-NODE-TLS-REJECT-UNAUTHORIZED at server.js:14"))).toBe(true);
    const cfg = baseConfig();
    cfg.transport = { tls_at: "proxy", session_cookies: [{ name: "sid", set_by: "health", secure: true, http_only: true }] };
    const decl = join(fixture(cfg), undefined, undefined, addFindings(cookie)).cov;
    expect(has(ep(decl, "GET", "/health").sets.adversarially_tested.gaps, "TRANSPORT_NOT_PERFORMED:")).toBe(false);
    expect(decl.global_diagnostics.some((d) => d.source === "RUN" && d.detail.startsWith("NOT_PERFORMED: tls_at 'proxy'"))).toBe(true);
    expect(decl.global_diagnostics.some((d) => d.detail.startsWith("NOT_PERFORMED: mutual TLS"))).toBe(true);
  });

  it("attributes a transport finding to the handler that contains it, and a shared helper only to the handlers that reach it", () => {
    const { cov } = join(fixture(baseConfig(), { "outbound.js": OUTBOUND }));
    const gaps = (p: string) => ep(cov, "GET", p).sets.adversarially_tested.gaps.filter((g) => g.startsWith("TRANSPORT_NOT_PERFORMED:"));
    expect(gaps("/direct")).toEqual([`TRANSPORT_NOT_PERFORMED:${ep(cov, "GET", "/direct").endpoint_id}: CDAS-NODE-TLS-REJECT-UNAUTHORIZED at outbound.js:7 applies, and no transport block is declared`]);
    // the helper (line 5) is reached from /shared-a directly and from /shared-b through relay(); /clean reaches nothing
    expect(gaps("/shared-a")).toEqual([`TRANSPORT_NOT_PERFORMED:${ep(cov, "GET", "/shared-a").endpoint_id}: CDAS-NODE-TLS-REJECT-UNAUTHORIZED at outbound.js:5 applies, and no transport block is declared`]);
    expect(gaps("/shared-b")).toEqual([`TRANSPORT_NOT_PERFORMED:${ep(cov, "GET", "/shared-b").endpoint_id}: CDAS-NODE-TLS-REJECT-UNAUTHORIZED at outbound.js:5 applies, and no transport block is declared`]);
    expect(gaps("/clean")).toEqual([]);
    expect(gaps("/health")).toEqual([]);
    // the module-level agent (line 4) is not inherited by the file's endpoints: a STATIC diagnostic naming why
    const agent = cov.global_diagnostics.find((d) => d.source === "STATIC" && d.detail.startsWith("CDAS-NODE-TLS-REJECT-UNAUTHORIZED at outbound.js:4"));
    expect(agent?.detail).toContain("attributed to no endpoint (HANDLER_CONTAINMENT: outbound.js:4 is module-level code");
    // an exported helper without a resolved caller stays unattributed, never assigned to every endpoint
    const lib = cov.global_diagnostics.find((d) => d.detail.startsWith("CDAS-NODE-TLS-REJECT-UNAUTHORIZED at outbound.js:6"));
    expect(lib?.detail).toContain("has no resolved caller in the scanned sources");
  });

  it("keeps the remainder of a partially attributed transport finding explicit", () => {
    const { cov } = join(fixture(baseConfig(), { "outbound.js": `${OUTBOUND}insecureGet('https://boot.example.com');\n` }));
    const d = cov.global_diagnostics.find((x) => x.detail.startsWith("CDAS-NODE-TLS-REJECT-UNAUTHORIZED at outbound.js:5"));
    expect(d?.detail).toMatch(/^CDAS-NODE-TLS-REJECT-UNAUTHORIZED at outbound\.js:5 \(STATICALLY_CONFIRMED\): attributed to EP-\w+, EP-\w+ \(HANDLER_CONTAINMENT\); also reached from unattributed contexts \(call at outbound\.js:\d+ is module-level code/);
    expect(has(ep(cov, "GET", "/shared-a").sets.adversarially_tested.gaps, "TRANSPORT_NOT_PERFORMED:")).toBe(true);
    expect(has(ep(cov, "GET", "/clean").sets.adversarially_tested.gaps, "TRANSPORT_NOT_PERFORMED:")).toBe(false);
  });

  it("makes a Node buffer finding traced to an endpoint's request data a NOT_PERFORMED gap of that endpoint only", () => {
    const { cov } = join(fixture(baseConfig(), { "outbound.js": OUTBOUND }));
    const up = ep(cov, "POST", "/upload");
    expect(up.sets.adversarially_tested.gaps.filter((g) => g.startsWith("BUFFER_NOT_PERFORMED:"))).toEqual([
      `BUFFER_NOT_PERFORMED:${up.endpoint_id}: the buffer boundary applies (request data of this endpoint reaches a buffer boundary (CDAS-NODE-BUFFER-ALLOC-SIZE at outbound.js:12)), and no binary_formats or json_lengths entry names a request of this endpoint`]);
    for (const p of ["/direct", "/clean", "/health"]) expect(has(ep(cov, "GET", p).sets.adversarially_tested.gaps, "BUFFER_NOT_PERFORMED:"), p).toBe(false);
    // an unresolved size (external call) is attributed to nobody and kept explicit
    const unresolved = cov.global_diagnostics.find((d) => d.family === "BUFFER" && d.detail.startsWith("CDAS-NODE-BUFFER-ALLOC-SIZE at outbound.js:14"));
    expect(unresolved?.detail).toMatch(/^CDAS-NODE-BUFFER-ALLOC-SIZE at outbound\.js:14 \(UNRESOLVED\): attributed to no endpoint \(REQUEST_TRACE: /);
    // a declaration naming the endpoint's request clears the NOT_PERFORMED gap (its cases then decide)
    const cfg = baseConfig();
    cfg.requests.push(r("upload", "POST", "/upload", "anon", ["anon"], { body: { size: 1, items: [1] } }));
    cfg.json_lengths = [{ request: "upload", count_pointer: "/size", of_pointer: "/items", max: 10 }];
    const decl = join(fixture(cfg, { "outbound.js": OUTBOUND })).cov;
    expect(has(ep(decl, "POST", "/upload").sets.adversarially_tested.gaps, "BUFFER_NOT_PERFORMED:")).toBe(false);
  });

  it("never gates on transport / buffer findings in test sources or attributed to test-origin endpoints", () => {
    const testRoutes = `const express = require('express');
const https = require('https');
const app = express();
app.get('/testonly', (req, res) => { https.get('https://t.example.com', { rejectUnauthorized: false }); Buffer.alloc(Number(req.query.n)); res.end(); });
module.exports = app;
`;
    const { cov } = join(fixture(baseConfig(), { "test/routes.test.js": testRoutes }));
    const t = ep(cov, "GET", "/testonly");
    expect(t.origin).toBe("test");
    expect(has(t.sets.adversarially_tested.gaps, "TRANSPORT_NOT_PERFORMED:") || has(t.sets.adversarially_tested.gaps, "BUFFER_NOT_PERFORMED:")).toBe(false);
    expect(cov.global_diagnostics.some((d) => d.source === "STATIC" && d.detail.includes("test/routes.test.js"))).toBe(false);
    expect(cov.gate.endpoint_blockers.some((b) => b.includes(t.endpoint_id))).toBe(false);
    expect(ep(cov, "GET", "/health").complete).toBe(true);
  });

  it("blocks when the static boundary report is missing, bound to other files or not performed", () => {
    const root = fixture(baseConfig());
    expect(has(join(root, undefined, undefined, () => null).cov.gate.endpoint_blockers, "BOUNDARY_RULES_NOT_PERFORMED:")).toBe(true);
    expect(has(join(root, undefined, undefined, (b) => ({ ...b, binding: { ...b.binding, subject_hash: "0".repeat(64) } })).cov.gate.endpoint_blockers, "BOUNDARY_SUBJECT_MISMATCH:")).toBe(true);
    const np = join(root, undefined, undefined, (b) => ({ ...b, analyses: [...b.analyses, { analysis_id: "cpp.boundary.buffer", status: "NOT_PERFORMED", reason: "no Stage 5B analysis", units: ["a.cpp"], deferred_to: "Stage 5B" }] })).cov;
    expect(np.gate.endpoint_blockers).toContain("BOUNDARY_NOT_PERFORMED:cpp.boundary.buffer: no Stage 5B analysis");
  });
});
