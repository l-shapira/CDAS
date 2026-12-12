import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";
import { logSwallowed } from "@cdas/core";

export const PLAYWRIGHT_CANDIDATE_CONFIGS = [
  "playwright.config.ts", "playwright.config.js", "playwright.config.mjs", "playwright.config.cjs",
] as const;

export const PLAYWRIGHT_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.PLAYWRIGHT,
  version: "1",
  kind: "deterministic",
  description: "Playwright browser-based verification against authorized local fixtures.",
  rule_ids: [STAGE10_RULE_IDS.PLAYWRIGHT_BROWSER],
  evidence_kind: "static",
  tool: { package: "@playwright/test", bin: "playwright" },
  applies_to: {
    include: ["**/*.spec.ts", "**/*.test.ts", "**/*.spec.js", "**/*.test.js", "playwright.config.*"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...PLAYWRIGHT_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

interface PlaywrightTestResult {
  status?: string;
  error?: { message?: string };
}

interface PlaywrightSpec {
  title: string;
  file?: string;
  line?: number;
  column?: number;
  tests?: { status?: string; results?: PlaywrightTestResult[] }[];
}

interface PlaywrightSuite {
  specs?: PlaywrightSpec[];
  suites?: PlaywrightSuite[];
}

export function parsePlaywrightOutput(rawJson: string): { observations: Observation[]; failedTests: number; passedTests: number } {
  const observations: Observation[] = [];
  let failedTests = 0;
  let passedTests = 0;

  try {
    const data = JSON.parse(rawJson);
    const walkSuites = (suite: PlaywrightSuite) => {
      if (suite.specs) {
        for (const spec of suite.specs) {
          if (spec.tests) {
            for (const t of spec.tests) {
              const status = t.status ?? (t.results && t.results[0]?.status);
              if (status === "passed") {
                passedTests++;
              } else if (status === "failed" || status === "timedOut") {
                failedTests++;
                const errMsg = t.results?.[0]?.error?.message ?? `Test failed: ${spec.title}`;
                observations.push({
                  rule: "PLAYWRIGHT-ASSERTION-FAILED",
                  severity: "error",
                  message: `${spec.title}: ${errMsg}`,
                  location: spec.file ? { path: spec.file, line: spec.line ?? null, column: spec.column ?? null } : null,
                });
              }
            }
          }
        }
      }
      if (suite.suites) {
        for (const s of suite.suites) walkSuites(s);
      }
    };

    if (data.suites && Array.isArray(data.suites)) {
      for (const s of data.suites) walkSuites(s as PlaywrightSuite);
    }
    if (data.errors && Array.isArray(data.errors)) {
      for (const err of data.errors) {
        observations.push({
          rule: "PLAYWRIGHT-EXECUTION-ERROR",
          severity: "error",
          message: err.message,
          location: err.location?.file ? { path: err.location.file, line: err.location.line ?? null, column: err.location.column ?? null } : null,
        });
      }
    }
  } catch (e) { logSwallowed("browser_playwright.walk_suites_failed", e);
    // Malformed JSON caught by caller
  }

  return { observations, failedTests, passedTests };
}

export const playwrightAdapter: SensorAdapter = {
  sensor_id: PLAYWRIGHT_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config, targets) => ["test", "--config", config, "--reporter=json", "--", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("playwright", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parsePlaywrightOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};
