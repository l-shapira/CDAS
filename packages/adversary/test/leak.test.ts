import { describe, expect, it } from "vitest";
import { detectLeaks, withLeak } from "../src/index.js";
import type { OracleOutcome } from "../src/oracle.js";

const PASS: OracleOutcome = { verdict: "PASS", reasons: ["ok"], evidence: {
  status: 200, body_sha256: null, body_bytes: 0, truncated: false, protected_value_matches: 0, state_before_sha256: null,
  state_after_sha256: null, error_code: null, target_exited: false, transport_error: null, live_after: null, leaks: [],
} };

describe("Stage 16b work item 1: leak-signature detection (leak.ts)", () => {
  it("detects a .NET stack trace", () => {
    const body = "500 Internal Server Error\n   at MyApp.Controllers.OrderController.Get(Int32 id) in /src/OrderController.cs:line 42";
    const f = detectLeaks(body);
    expect(f.some((x) => x.class === "DOTNET_STACK_TRACE")).toBe(true);
  });

  it("detects a Node/V8 stack trace", () => {
    const body = "TypeError: Cannot read properties of undefined\n    at Object.handler (/app/src/routes/user.js:88:17)";
    const f = detectLeaks(body);
    expect(f.some((x) => x.class === "NODE_STACK_TRACE")).toBe(true);
  });

  it("detects a Python traceback", () => {
    const body = 'Traceback (most recent call last):\n  File "/app/views.py", line 12, in get\n    raise ValueError()';
    const f = detectLeaks(body);
    expect(f.some((x) => x.class === "PYTHON_STACK_TRACE")).toBe(true);
  });

  it("detects database driver error text", () => {
    const f = detectLeaks('{"error":"SQLSTATE[23000]: duplicate key value violates unique constraint \\"users_email_key\\""}');
    expect(f.some((x) => x.class === "DB_ERROR_TEXT")).toBe(true);
  });

  it("detects an absolute server filesystem path (Unix and Windows)", () => {
    expect(detectLeaks("open failed: /var/www/app/config/secrets.yml").some((x) => x.class === "ABSOLUTE_SERVER_PATH")).toBe(true);
    expect(detectLeaks('path: C:\\Users\\svc-app\\config\\appsettings.json').some((x) => x.class === "ABSOLUTE_SERVER_PATH")).toBe(true);
  });

  it("detects PEM private key material", () => {
    const body = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK...\n-----END RSA PRIVATE KEY-----";
    const f = detectLeaks(body);
    expect(f.some((x) => x.class === "PRIVATE_KEY_MATERIAL")).toBe(true);
  });

  it("detects a connection string with embedded credentials", () => {
    const f = detectLeaks("connecting to postgres://appuser:s3cr3t@db.internal:5432/app");
    expect(f.some((x) => x.class === "CONNECTION_STRING")).toBe(true);
  });

  it("detects a framework debug/developer exception page marker", () => {
    const f = detectLeaks("<title>Server Error</title><h1>Werkzeug Debugger</h1>");
    expect(f.some((x) => x.class === "FRAMEWORK_DEBUG_PAGE")).toBe(true);
  });

  it("an ordinary success body produces no findings", () => {
    expect(detectLeaks(JSON.stringify({ id: 1, name: "ok" }))).toEqual([]);
  });

  it("caps matches per class and never stores the full secret: excerpt is bounded, a hash stands in for the rest", () => {
    const body = Array.from({ length: 10 }, (_, i) => `postgres://u:p${i}@h/db`).join(" ");
    const f = detectLeaks(body).filter((x) => x.class === "CONNECTION_STRING");
    expect(f.length).toBe(5);
    for (const x of f) {
      expect(x.excerpt.length).toBeLessThanOrEqual(83);
      expect(x.match_sha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it("is deterministic: the same body yields the same findings in the same order", () => {
    const body = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\nat Object.f (/app/x.js:1:1)";
    expect(detectLeaks(body)).toEqual(detectLeaks(body));
  });
});

describe("Stage 16b work item 1: withLeak (resolved 2026-11-01 — separate finding, never an override)", () => {
  it("attaches leaks to evidence without changing verdict or reasons", () => {
    const out = withLeak(PASS, { status: 200, body: "Traceback (most recent call last):\n  File \"/app.py\", line 1, in <module>", body_bytes: 10, truncated: false, error: null, target_exited: false });
    expect(out.verdict).toBe("PASS");
    expect(out.reasons).toEqual(["ok"]);
    expect(out.evidence.leaks.length).toBeGreaterThan(0);
    expect(out.evidence.leaks[0]!.class).toBe("PYTHON_STACK_TRACE");
  });

  it("a FAIL case with a leak stays FAIL with its own reasons; the leak is additional evidence, not a cause", () => {
    const fail: OracleOutcome = { ...PASS, verdict: "FAIL", reasons: ["SERVER_ERROR: status 500"] };
    const out = withLeak(fail, { status: 500, body: "at Object.f (/app/x.js:1:1)", body_bytes: 10, truncated: false, error: null, target_exited: false });
    expect(out.verdict).toBe("FAIL");
    expect(out.reasons).toEqual(["SERVER_ERROR: status 500"]);
    expect(out.evidence.leaks.length).toBeGreaterThan(0);
  });

  it("a clean body leaves evidence.leaks empty and the outcome untouched", () => {
    const out = withLeak(PASS, { status: 200, body: '{"ok":true}', body_bytes: 10, truncated: false, error: null, target_exited: false });
    expect(out).toBe(PASS);
  });

  it("no observation, a transport error, or an empty body never runs the scan", () => {
    expect(withLeak(PASS, null)).toBe(PASS);
    expect(withLeak(PASS, { status: null, body: "", body_bytes: 0, truncated: false, error: "ECONNRESET", target_exited: false })).toBe(PASS);
    expect(withLeak(PASS, { status: 200, body: "", body_bytes: 0, truncated: false, error: null, target_exited: false })).toBe(PASS);
  });
});
