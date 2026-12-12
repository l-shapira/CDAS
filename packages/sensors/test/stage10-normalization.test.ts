import { describe, expect, it } from "vitest";
import { parseRestlerOutput } from "../src/dynamic-restler.js";
import { parseZapOutput } from "../src/dynamic-zap.js";
import { parseNucleiJsonLines } from "../src/dynamic-nuclei.js";
import { parseSharpFuzzOutput } from "../src/fuzz-sharpfuzz.js";
import { parsePlaywrightOutput } from "../src/browser-playwright.js";
import { parseCoverletJson } from "../src/coverage-coverlet.js";
import { parseSanitizerOutput } from "../src/native-fuzz-sanitizers.js";

describe("Stage 10 Output Normalization and Evidence Mapping", () => {
  it("normalizes RESTler bug buckets and error logs", () => {
    const rawRestler = `
      [
        {"bug_type": "500Error", "endpoint": "/api/users/{id}", "verb": "GET", "status_code": 500, "details": "NullReferenceException"},
        {"bug_type": "ResourceHierarchy", "endpoint": "/api/orders", "verb": "POST", "status_code": 404}
      ]
    `;
    const { observations, bugs } = parseRestlerOutput(rawRestler);
    expect(bugs.length).toBe(2);
    expect(observations.length).toBe(2);
    expect(observations[0]?.rule).toBe("RESTLER-500Error");
    expect(observations[0]?.severity).toBe("error");
    expect(observations[0]?.location?.path).toBe("/api/users/{id}");
  });

  it("normalizes OWASP ZAP Automation Framework JSON alerts", () => {
    const zapJson = JSON.stringify({
      site: [{
        "@name": "http://localhost:3000",
        alerts: [
          {
            alert: "SQL Injection",
            cweid: "89",
            riskdesc: "High (Medium)",
            uri: "http://localhost:3000/api/items",
            param: "category",
            attack: "' OR '1'='1",
          },
          {
            alert: "Missing Anti-clickjacking Header",
            cweid: "1021",
            riskdesc: "Medium (Medium)",
            uri: "http://localhost:3000/login",
          },
        ],
      }],
    });
    const { observations, alerts } = parseZapOutput(zapJson);
    expect(alerts.length).toBe(2);
    expect(observations.length).toBe(2);
    expect(observations[0]?.rule).toBe("ZAP-89");
    expect(observations[0]?.severity).toBe("error");
    expect(observations[0]?.message).toContain("SQL Injection (CWE-89)");
  });

  it("normalizes Nuclei JSON-lines template findings", () => {
    const nucleiLines = [
      JSON.stringify({
        "template-id": "cors-misconfig",
        info: { name: "CORS Misconfiguration", severity: "medium" },
        host: "http://localhost:3000",
        "matched-at": "http://localhost:3000/api/profile",
      }),
      JSON.stringify({
        "template-id": "exposed-git",
        info: { name: "Git Config Exposure", severity: "high" },
        host: "http://localhost:3000",
        "matched-at": "http://localhost:3000/.git/config",
      }),
    ].join("\n");

    const { observations, findings } = parseNucleiJsonLines(nucleiLines);
    expect(findings.length).toBe(2);
    expect(observations.length).toBe(2);
    expect(observations[0]?.rule).toBe("NUCLEI-cors-misconfig");
    expect(observations[1]?.rule).toBe("NUCLEI-exposed-git");
    expect(observations[1]?.severity).toBe("error");
  });

  it("normalizes SharpFuzz crash outputs", () => {
    const sharpFuzzOutput = `
      [+] Target assembly loaded
      System.ArgumentOutOfRangeException: Specified argument was out of the range of valid values.
         at FuzzApp.Parser.Parse(Byte[] data) in E:\\test\\Parser.cs:line 42
    `;
    const { observations, crashes } = parseSharpFuzzOutput(sharpFuzzOutput);
    expect(crashes.length).toBe(1);
    expect(observations.length).toBe(1);
    expect(observations[0]?.rule).toBe("SHARPFUZZ-CRASH");
    expect(observations[0]?.message).toContain("ArgumentOutOfRangeException");
  });

  it("normalizes Playwright test results and failures", () => {
    const playwrightJson = JSON.stringify({
      suites: [{
        specs: [
          {
            title: "should authenticate user",
            file: "tests/auth.spec.ts",
            line: 12,
            tests: [{ status: "passed" }],
          },
          {
            title: "should reject invalid token",
            file: "tests/auth.spec.ts",
            line: 25,
            tests: [{ status: "failed", results: [{ error: { message: "expected 401 got 200" } }] }],
          },
        ],
      }],
    });
    const { observations, passedTests, failedTests } = parsePlaywrightOutput(playwrightJson);
    expect(passedTests).toBe(1);
    expect(failedTests).toBe(1);
    expect(observations.length).toBe(1);
    expect(observations[0]?.rule).toBe("PLAYWRIGHT-ASSERTION-FAILED");
    expect(observations[0]?.location?.path).toBe("tests/auth.spec.ts");
    expect(observations[0]?.location?.line).toBe(25);
  });

  it("normalizes Coverlet coverage without generating percentage security scores", () => {
    const coverletJson = JSON.stringify({
      "Shop.dll": {
        "Shop.Services.OrderService": {
          "OrderService.cs": {
            "ProcessOrder": {
              Lines: { 10: 1, 11: 1, 12: 0 },
              Branches: [{ Line: 11, Hits: 2 }, { Line: 11, Hits: 0 }],
            },
          },
        },
      },
    });
    const { observations, summary, files } = parseCoverletJson(coverletJson);
    expect(files.length).toBe(1);
    expect(summary.total_lines).toBe(3);
    expect(summary.covered_lines).toBe(2);
    expect(summary.total_branches).toBe(2);
    expect(summary.covered_branches).toBe(1);
    expect(observations.length).toBe(1);
    expect(observations[0]?.rule).toBe("COVERLET-METRIC");
    expect(observations[0]?.message).toContain("2/3 lines, 1/2 branches");
    // Explicit check: no percentage security claim
    expect(observations[0]?.message).not.toContain("percent secure");
    expect(observations[0]?.message).not.toContain("% secure");
  });

  it("normalizes AddressSanitizer and UndefinedBehaviorSanitizer crashes", () => {
    const asanOutput = `
      ==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014
      READ of size 4 at 0x602000000014 thread T0
          #0 0x401234 in process_packet /work/src/network.cpp:88:12
          #1 0x401567 in main /work/src/main.cpp:25:5
      SUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/network.cpp:88:12 in process_packet
    `;
    const asanRes = parseSanitizerOutput(asanOutput);
    expect(asanRes.reports.length).toBe(1);
    expect(asanRes.reports[0]?.sanitizer).toBe("ASan");
    expect(asanRes.reports[0]?.defect_type).toBe("heap-buffer-overflow");
    expect(asanRes.reports[0]?.location?.file).toBe("/work/src/network.cpp");
    expect(asanRes.reports[0]?.location?.line).toBe(88);
    expect(asanRes.observations[0]?.rule).toBe("ASAN-HEAP-BUFFER-OVERFLOW");

    const ubsanOutput = `/work/src/math.cpp:45:10: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'`;
    const ubsanRes = parseSanitizerOutput(ubsanOutput);
    expect(ubsanRes.reports.length).toBe(1);
    expect(ubsanRes.reports[0]?.sanitizer).toBe("UBSan");
    expect(ubsanRes.reports[0]?.location?.file).toBe("/work/src/math.cpp");
    expect(ubsanRes.reports[0]?.location?.line).toBe(45);
    expect(ubsanRes.observations[0]?.rule).toBe("UBSAN-UNDEFINED-BEHAVIOR");
  });
});
