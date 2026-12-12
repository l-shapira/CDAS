import { describe, expect, it } from "vitest";
import { BoundaryRulesSchema, runBoundaryRules, type BoundaryFinding } from "../src/index.js";
import { fixtureRepo } from "./fixtures.js";

const TLS = `import https from "https";
import express from "express";
declare const session: any;
declare function verify(h: string, c: unknown): Error | undefined;
const app = express();
export const agent = new https.Agent({ rejectUnauthorized: false });
export const safeAgent = new https.Agent({ rejectUnauthorized: true });
export const cfgAgent = new https.Agent({ rejectUnauthorized: process.env.STRICT !== "0" });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
https.request({ host: "a.example", checkServerIdentity: () => undefined });
https.request({ host: "b.example", checkServerIdentity: (h: string, c: unknown) => verify(h, c) });
fetch("http://payments.example.com/charge");
fetch("http://localhost:3000/x");
fetch("https://payments.example.com/charge");
export const client = { baseURL: "http://api.example.com" };
export const SVG_NS = "http://www.w3.org/2000/svg";
app.post("/login", (req: any, res: any) => {
  res.cookie("sid", "v", { secure: false, httpOnly: true });
  res.cookie("sid2", "v", { secure: req.secure, httpOnly: false });
  res.json({});
});
app.use(session({ secret: "s", cookie: { secure: "auto", httpOnly: true } }));
`;

const BUF = `import express from "express";
import { lookupSize } from "size-lib";
const app = express();
function sizeOf(n: any) { return Number(n) * 2; }
app.post("/direct", (req: any, res: any) => { const b = Buffer.alloc(req.body.size); res.json({ n: b.length }); });
app.post("/indirect", (req: any, res: any) => { const len = req.query.len; const n = sizeOf(len); const b = Buffer.allocUnsafe(n); res.json({ n: b.length }); });
app.post("/const", (req: any, res: any) => { const b = Buffer.alloc(1024); const v = new DataView(new ArrayBuffer(16)); res.json({ n: b.length + v.getUint32(4) }); });
app.post("/unresolved", (req: any, res: any) => { const b = Buffer.alloc(lookupSize()); res.json({ n: b.length }); });
app.post("/offset", (req: any, res: any) => { const b = Buffer.alloc(64); const x = b.readUInt32LE(req.body.off); const s = b.subarray(0, req.query.end); res.json({ x, n: s.length }); });
app.post("/ambiguous", (req: any, res: any) => { const a = new Uint8Array(req.body.data); res.json({ n: a.length }); });
app.post("/computed", (req: any, res: any) => { const b = Buffer.alloc(8); res.json({ v: (b as any)[req.body.m](0) }); });
`;

const TEST_SRC = `import https from "https";
export const testAgent = new https.Agent({ rejectUnauthorized: false });
`;

const repo = (): string => fixtureRepo({
  "package.json": JSON.stringify({ name: "boundary", version: "1.0.0", private: true, dependencies: { express: "4.21.2", "size-lib": "1.0.0" },
    scripts: { start: "node dist/server.js", "start:insecure": "NODE_TLS_REJECT_UNAUTHORIZED=0 node dist/server.js" } }, null, 2),
  "docs/requirements.md": "# requirements\n",
  "src/tls.ts": TLS,
  "src/buf.ts": BUF,
  "test/tls.test.ts": TEST_SRC,
});

const lineOf = (src: string, needle: string): number => src.split("\n").findIndex((l) => l.includes(needle)) + 1;

describe("Stage 9c static boundary rules (Node)", () => {
  const { report } = runBoundaryRules(repo());
  const at = (path: string, src: string, needle: string): BoundaryFinding[] =>
    report.findings.filter((f) => f.location.path === path && f.location.line === lineOf(src, needle));
  const one = (path: string, src: string, needle: string): BoundaryFinding => {
    const xs = at(path, src, needle);
    expect(xs, `${path}: ${needle}`).toHaveLength(1);
    return xs[0]!;
  };

  it("validates against the schema, is deterministic and SYNTAX_ONLY", () => {
    expect(BoundaryRulesSchema.parse(report)).toEqual(report);
    expect(report.mode).toBe("SYNTAX_ONLY");
    expect(runBoundaryRules(repo()).report).toEqual(report);
    expect(new Set(report.findings.map((f) => f.finding_id)).size).toBe(report.findings.length);
  });

  it("TLS validation: literal false confirmed, true silent, non-literal unresolved, test source non-gating", () => {
    const f = one("src/tls.ts", TLS, "rejectUnauthorized: false");
    expect([f.rule_id, f.status, f.origin_class, f.family]).toEqual(["CDAS-NODE-TLS-REJECT-UNAUTHORIZED", "STATICALLY_CONFIRMED", "production", "TRANSPORT"]);
    expect(at("src/tls.ts", TLS, "rejectUnauthorized: true")).toEqual([]);
    expect(one("src/tls.ts", TLS, "process.env.STRICT").status).toBe("UNRESOLVED");
    const t = one("test/tls.test.ts", TEST_SRC, "rejectUnauthorized: false");
    expect([t.status, t.origin_class]).toEqual(["STATICALLY_CONFIRMED", "test"]);
  });

  it("NODE_TLS_REJECT_UNAUTHORIZED in source and package.json scripts", () => {
    expect(one("src/tls.ts", TLS, "NODE_TLS_REJECT_UNAUTHORIZED").status).toBe("STATICALLY_CONFIRMED");
    const p = report.findings.filter((f) => f.location.path === "package.json");
    expect(p.map((x) => [x.rule_id, x.status, x.location.symbol])).toEqual([["CDAS-NODE-TLS-ENV-DISABLED", "STATICALLY_CONFIRMED", "scripts.start:insecure"]]);
  });

  it("checkServerIdentity: always-undefined confirmed, other overrides unresolved", () => {
    expect(one("src/tls.ts", TLS, "() => undefined").status).toBe("STATICALLY_CONFIRMED");
    expect(one("src/tls.ts", TLS, "verify(h, c)").status).toBe("UNRESOLVED");
  });

  it("plaintext outbound: non-loopback http:// at a call or URL property; loopback, https and namespaces silent", () => {
    expect(one("src/tls.ts", TLS, "http://payments.example.com").rule_id).toBe("CDAS-NODE-TLS-PLAINTEXT-OUTBOUND");
    expect(one("src/tls.ts", TLS, "http://api.example.com").status).toBe("STATICALLY_CONFIRMED");
    expect(at("src/tls.ts", TLS, "localhost:3000")).toEqual([]);
    expect(at("src/tls.ts", TLS, "https://payments.example.com")).toEqual([]);
    expect(at("src/tls.ts", TLS, "SVG_NS")).toEqual([]);
  });

  it("cookies: secure/httpOnly false confirmed, non-literal unresolved, secure 'auto' silent", () => {
    const a = one("src/tls.ts", TLS, `"sid", "v", { secure: false`);
    expect([a.rule_id, a.status]).toEqual(["CDAS-NODE-COOKIE-INSECURE", "STATICALLY_CONFIRMED"]);
    expect(a.message).toContain("secure is false");
    const b = at("src/tls.ts", TLS, "sid2").map((x) => [x.status, x.message.includes("httpOnly") ? "httpOnly" : "secure"]).sort();
    expect(b).toEqual([["STATICALLY_CONFIRMED", "httpOnly"], ["UNRESOLVED", "secure"]]);
    expect(at("src/tls.ts", TLS, `secure: "auto"`)).toEqual([]);
  });

  it("buffer, direct request input: confirmed with endpoint and source provenance", () => {
    const f = one("src/buf.ts", BUF, `"/direct"`);
    expect([f.rule_id, f.status, f.family]).toEqual(["CDAS-NODE-BUFFER-ALLOC-SIZE", "STATICALLY_CONFIRMED", "BUFFER"]);
    expect(f.endpoint_ids).toHaveLength(1);
    const o = f.trace!.find((x) => x.kind === "REQUEST")!;
    expect([o.channel, o.property]).toEqual(["body", "size"]);
    expect(o.path[0]!.role).toBe("source");
  });

  it("buffer, indirect through a variable and a helper function: confirmed, hop recorded", () => {
    const f = one("src/buf.ts", BUF, `"/indirect"`);
    expect(f.status).toBe("STATICALLY_CONFIRMED");
    const o = f.trace!.find((x) => x.kind === "REQUEST")!;
    expect([o.channel, o.property]).toEqual(["query", "len"]);
    expect(o.hops).toBeGreaterThan(0);
    expect(o.path.some((s) => s.note.includes("sizeOf"))).toBe(true);
  });

  it("buffer, constant sizes: no finding (counted as evaluated); unresolved origin stays UNRESOLVED", () => {
    expect(at("src/buf.ts", BUF, `"/const"`)).toEqual([]);
    const u = one("src/buf.ts", BUF, `"/unresolved"`);
    expect(u.status).toBe("UNRESOLVED");
    expect(u.message).toContain("request influence is not excluded");
    expect(u.trace!.some((x) => x.kind === "EXTERNAL_CALL")).toBe(true);
    const alloc = report.rule_summary.find((r) => r.rule_id === "CDAS-NODE-BUFFER-ALLOC-SIZE")!;
    expect(alloc.evaluated).toBeGreaterThan(alloc.confirmed + alloc.unresolved + alloc.outside_capability);
  });

  it("buffer offsets, ambiguous constructor and computed member call", () => {
    const off = at("src/buf.ts", BUF, `"/offset"`).filter((f) => f.status === "STATICALLY_CONFIRMED");
    expect(off.map((f) => f.rule_id).sort()).toEqual(["CDAS-NODE-BUFFER-OFFSET", "CDAS-NODE-BUFFER-OFFSET"]);
    expect(off.map((f) => f.message.split(" is ")[0]).sort()).toEqual(["buffer .subarray argument 1", "readUInt32LE offset"]);
    const amb = one("src/buf.ts", BUF, `"/ambiguous"`);
    expect([amb.status, amb.rule_id]).toEqual(["UNRESOLVED", "CDAS-NODE-BUFFER-ALLOC-SIZE"]);
    expect(one("src/buf.ts", BUF, `"/computed"`).status).toBe("OUTSIDE_CAPABILITY");
  });

  it("ledger states the syntax-only limits", () => {
    expect(report.analyses.map((a) => [a.analysis_id, a.status])).toEqual([["node.boundary.transport", "PARTIAL"], ["node.boundary.buffer", "PARTIAL"]]);
  });
});

const ATTR = `import https from "https";
import express from "express";
const app = express();
export const agent = new https.Agent({ rejectUnauthorized: false });
function helper() { return https.request({ host: "h.example", rejectUnauthorized: false }); }
app.get("/nested", (req: any, res: any) => { setTimeout(() => https.request({ host: "n.example", rejectUnauthorized: false }), 0); res.end(); });
app.get("/a", (req: any, res: any) => { helper(); res.end(); });
app.get("/b", (req: any, res: any) => { helper(); res.end(); });
app.get("/plain", (req: any, res: any) => res.end());
app.post("/buf", (req: any, res: any) => { const b = Buffer.alloc(req.body.n); res.json({ n: b.length }); });
`;

describe("Stage 9c boundary finding attribution", () => {
  const { report, capture } = runBoundaryRules(fixtureRepo({
    "package.json": JSON.stringify({ name: "attr", version: "1.0.0", private: true, dependencies: { express: "4.21.2" },
      scripts: { "start:insecure": "NODE_TLS_REJECT_UNAUTHORIZED=0 node dist/server.js" } }, null, 2),
    "src/attr.ts": ATTR,
  }));
  const one = (needle: string): BoundaryFinding => {
    const xs = report.findings.filter((f) => f.location.path === "src/attr.ts" && f.location.line === lineOf(ATTR, needle));
    expect(xs, needle).toHaveLength(1);
    return xs[0]!;
  };
  const epAt = (path: string): string => {
    const e = capture.node.endpoints.find((x) => x.path === path);
    expect(e, path).toBeDefined();
    return e!.endpoint_id;
  };

  it("transport: a closure nested in a handler is that handler's; a shared helper belongs to exactly its calling handlers", () => {
    const n = one(`"/nested"`);
    expect([n.attribution.basis, n.endpoint_ids, n.attribution.unattributed]).toEqual(["HANDLER_CONTAINMENT", [epAt("/nested")], []]);
    const h = one("function helper");
    expect(h.endpoint_ids).toEqual([epAt("/a"), epAt("/b")].sort());
    expect(h.attribution.unattributed).toEqual([]);
    expect(report.findings.some((f) => f.endpoint_ids.includes(epAt("/plain")))).toBe(false);
  });

  it("transport: module-level code and package.json scripts are not attributed, and say why", () => {
    const a = one("export const agent");
    expect(a.endpoint_ids).toEqual([]);
    expect(a.attribution).toEqual({ basis: "HANDLER_CONTAINMENT", unattributed: [`src/attr.ts:${lineOf(ATTR, "export const agent")} is module-level code (not inside a function): not attributable to a handler`] });
    const p = report.findings.find((f) => f.location.path === "package.json")!;
    expect([p.endpoint_ids, p.attribution.basis]).toEqual([[], "NONE"]);
  });

  it("buffer: attributed by the request-data trace", () => {
    const b = one(`"/buf"`);
    expect([b.attribution.basis, b.endpoint_ids, b.attribution.unattributed]).toEqual(["REQUEST_TRACE", [epAt("/buf")], []]);
  });
});
