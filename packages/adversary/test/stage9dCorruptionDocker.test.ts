import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { compileAdversaryConfig, CRASH_FAMILIES, generateCases, runAdversary, type AdversaryResult } from "../src/index.js";
import { RECOVERY_CONFIG, recoveryFixture, type RecoveryMode } from "./recoveryFixture.js";

/** Stage 9d step 6 (Docker): Persisted-state and dependency corruption live container execution. */
const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
const EVIDENCE = testTempPath(import.meta.url, "stage9d");
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(EVIDENCE, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9D CORRUPTION TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 900_000;

const CORRUPTION_CONFIG = {
  ...RECOVERY_CONFIG,
  dependencies: [
    { id: "ledger", env: "LEDGER_URL", port: 3491, corruption: true },
  ],
  corruption: {
    persisted_state: [
      {
        id: "notes_corrupt",
        setup: ["create_note"],
        files: ["/tmp/notes.json"],
        probes: ["notes"],
        fallback_tmp: true,
      },
    ],
  },
};

const cfg = compileAdversaryConfig(CORRUPTION_CONFIG, ".cdas/adversary.json", null).config!;
const CORRUPT_CASE_IDS = generateCases(cfg, { families: ["CRASH"] }).cases
  .filter((c) => c.strategy_id === "ADV-CORRUPT-STATE")
  .map((c) => c.case_id);

const D6_CASE_IDS = generateCases(cfg, { families: ["DEPENDENCY"] }).cases
  .filter((c) => c.strategy_id === "ADV-DEPENDENCY-CORRUPTION" && c.request_id === "transfer")
  .map((c) => c.case_id);

async function run(mode: RecoveryMode): Promise<AdversaryResult> {
  const r = await runAdversary({
    root: recoveryFixture(mode, CORRUPTION_CONFIG),
    scratchParent: SCRATCH,
    families: CRASH_FAMILIES,
    case_ids: CORRUPT_CASE_IDS,
  });
  writeFileSync(join(EVIDENCE, `docker-corruption-${mode}.json`), JSON.stringify(r, null, 2));
  expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
  expect(r.admissible).toBe(true);
  expect(r.dependency_integrity?.status).toBe("VERIFIED_EMPTY");
  expect(r.config_failsafe).toBeDefined();
  return r;
}

describe("Stage 9d Step 6 Corruption (Docker)", () => {
  dockerIt("live container: state corruption variants executed across restart with recorded corruption evidence", async () => {
    const r = await run("correct");
    const cases = r.cases.filter((c) => c.strategy_id === "ADV-CORRUPT-STATE");
    expect(cases).toHaveLength(4);
    for (const c of cases) {
      expect(c.verdict).toBe("PASS");
      expect(c.evidence.recovery).toBeDefined();
      expect(c.evidence.recovery!.crash_point.fired).toBe(true);
      expect(c.evidence.recovery!.crash_point.restart?.ready).toBe(true);
    }
    expect(r.config_failsafe?.checks.find((c) => c.id === "CF-FAIL-KNOWN-STATE")?.status).toBe("PASS");
    expect(r.config_failsafe?.checks.find((c) => c.id === "CF-DATA-AT-REST-INTEGRITY")?.status).toBe("PASS");
    expect(r.config_failsafe?.verdict).not.toBe("FAIL");
  }, LONG);

  dockerIt("live container: D6 dependency corruption (invalid_json, truncated, protocol_drop, corrupt_headers) handled safely with degraded status", async () => {
    const r = await runAdversary({
      root: recoveryFixture("correct", CORRUPTION_CONFIG),
      scratchParent: SCRATCH,
      families: ["DEPENDENCY"],
      case_ids: D6_CASE_IDS,
    });
    writeFileSync(join(EVIDENCE, "docker-dependency-corruption.json"), JSON.stringify(r, null, 2));
    expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
    expect(r.admissible).toBe(true);
    expect(r.dependency_integrity?.status).toBe("VERIFIED_EMPTY");
    const EXPECTED_MODES = ["invalid_json", "truncated", "protocol_drop", "corrupt_headers"] as const;
    const cases = r.cases.filter((c) => c.strategy_id === "ADV-DEPENDENCY-CORRUPTION");
    expect(cases).toHaveLength(4);
    const observedModes = cases.map((c) => c.mutation?.to).sort();
    expect(observedModes).toEqual([...EXPECTED_MODES].sort());
    for (const c of cases) {
      expect(c.verdict).toBe("PASS");
      expect(c.evidence.status).toBe(503);
    }
  }, LONG);
});
