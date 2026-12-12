import { createRng, logSwallowed } from "@cdas/core";
import { compareDecimal } from "@cdas/findings";
import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";

export const FSCHECK_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.FSCHECK,
  version: "1",
  kind: "deterministic",
  description: ".NET property-based testing generation using FsCheck from declared rules and contracts.",
  rule_ids: [STAGE10_RULE_IDS.FSCHECK_PROPERTY],
  evidence_kind: "static",
  tool: { package: "FsCheck", bin: "dotnet" },
  applies_to: {
    include: ["**/*.csproj", "**/*.fsproj"],
    exclude: ["**/obj/**", "**/bin/**"],
  },
  config: { any_of: ["Directory.Build.props", "FsCheck.config.json", "nuget.config"] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export const FAST_CHECK_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.FAST_CHECK,
  version: "1",
  kind: "deterministic",
  description: "JavaScript/TypeScript property-based testing and §34.9 magnitude/envelope invariant verification.",
  rule_ids: [STAGE10_RULE_IDS.FAST_CHECK_PROPERTY, STAGE10_RULE_IDS.PROP_ENVELOPE_REJECT, STAGE10_RULE_IDS.PROP_ROUNDTRIP_SERIAL],
  evidence_kind: "static",
  tool: { package: "fast-check", bin: "vitest" },
  applies_to: {
    include: ["**/*.ts", "**/*.js", "package.json", ".cdas/envelopes.json"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: ["package.json", ".cdas/envelopes.json", "vitest.config.ts"] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

/** Declared value envelope boundary descriptor for §34.9 properties */
export interface ValueEnvelopeSpec {
  declaration_id: string;
  field: string;
  min: string;
  max: string;
  unit?: string | undefined;
  precision?: number | undefined;
  scale?: number | undefined;
}

export interface PropertyRunResult {
  property_id: string;
  status: "PASS" | "FAIL";
  seed: string;
  iterations: number;
  counterexample?: {
    value: unknown;
    error: string;
    shrunk_iterations?: number | undefined;
  } | undefined;
  reasons: string[];
}

/**
 * §34.9 Property 1: For all generated values, out-of-envelope values MUST be rejected
 * and produce no side effect.
 */
export function verifyEnvelopeBoundsProperty(
  envelope: ValueEnvelopeSpec,
  validator: (val: string) => { accepted: boolean; side_effect_occurred: boolean },
  seed = "cdas-envelope-prop-seed",
  iterations = 100,
): PropertyRunResult {
  const rng = createRng(seed);
  const minDec = envelope.min;
  const maxDec = envelope.max;

  // Verify valid boundaries first
  const minCheck = validator(minDec);
  if (!minCheck.accepted) {
    return {
      property_id: STAGE10_RULE_IDS.PROP_ENVELOPE_REJECT,
      status: "FAIL",
      seed,
      iterations: 0,
      counterexample: { value: minDec, error: `declared boundary min ${minDec} was incorrectly rejected` },
      reasons: [`boundary min '${minDec}' rejected`],
    };
  }

  const maxCheck = validator(maxDec);
  if (!maxCheck.accepted) {
    return {
      property_id: STAGE10_RULE_IDS.PROP_ENVELOPE_REJECT,
      status: "FAIL",
      seed,
      iterations: 0,
      counterexample: { value: maxDec, error: `declared boundary max ${maxDec} was incorrectly rejected` },
      reasons: [`boundary max '${maxDec}' rejected`],
    };
  }

  // Generate out-of-envelope samples: below min, above max, large negative, large positive
  for (let i = 0; i < iterations; i++) {
    const isBelow = i % 2 === 0;
    let candidate: string;

    if (isBelow) {
      const offset = (rng.int(1, 1000000)).toString();
      const minNum = parseFloat(minDec);
      candidate = isNaN(minNum) ? `-${offset}` : (minNum - parseFloat(offset)).toString();
      if (compareDecimal(candidate, minDec) >= 0) {
        candidate = `-${offset}999999999`;
      }
    } else {
      const offset = (rng.int(1, 1000000)).toString();
      const maxNum = parseFloat(maxDec);
      candidate = isNaN(maxNum) ? offset : (maxNum + parseFloat(offset)).toString();
      if (compareDecimal(candidate, maxDec) <= 0) {
        candidate = `999999999999${offset}`;
      }
    }

    const res = validator(candidate);
    if (res.accepted || res.side_effect_occurred) {
      return {
        property_id: STAGE10_RULE_IDS.PROP_ENVELOPE_REJECT,
        status: "FAIL",
        seed,
        iterations: i + 1,
        counterexample: {
          value: candidate,
          error: res.accepted
            ? `out-of-envelope value ${candidate} was accepted (envelope [${minDec}, ${maxDec}])`
            : `out-of-envelope value ${candidate} triggered unauthorized side-effects`,
        },
        reasons: [`out-of-envelope violation for candidate '${candidate}'`],
      };
    }
  }

  return {
    property_id: STAGE10_RULE_IDS.PROP_ENVELOPE_REJECT,
    status: "PASS",
    seed,
    iterations,
    reasons: [`verified ${iterations} property iterations: all out-of-envelope values rejected without side effects`],
  };
}

/**
 * §34.9 Property 2: Serialization round-trip preserves both amount and unit exactly.
 */
export function verifySerializationPreservationProperty(
  units: readonly string[] = ["USD", "EUR", "GBP", "JPY", "SAT"],
  serializer: (amount: string, unit: string) => string,
  deserializer: (payload: string) => { amount: string; unit: string },
  seed = "cdas-serialize-prop-seed",
  iterations = 100,
): PropertyRunResult {
  const rng = createRng(seed);

  for (let i = 0; i < iterations; i++) {
    const whole = rng.int(0, 100000000).toString();
    const fracLen = rng.int(0, 6);
    const frac = fracLen > 0 ? rng.int(0, 10 ** fracLen - 1).toString().padStart(fracLen, "0") : "";
    const isNeg = rng.int(0, 1) === 1;
    const amount = `${isNeg ? "-" : ""}${whole}${frac ? `.${frac}` : ""}`;
    const unit = units[rng.int(0, units.length - 1)] ?? "USD";

    let serialized: string;
    try {
      serialized = serializer(amount, unit);
    } catch (e) { logSwallowed("property_checks.verify_serialization_preservation_property_failed", e);
      return {
        property_id: STAGE10_RULE_IDS.PROP_ROUNDTRIP_SERIAL,
        status: "FAIL",
        seed,
        iterations: i + 1,
        counterexample: { value: { amount, unit }, error: `serialization failed: ${(e as Error).message}` },
        reasons: [`serialization error on (${amount}, ${unit})`],
      };
    }

    let deserialized: { amount: string; unit: string };
    try {
      deserialized = deserializer(serialized);
    } catch (e) { logSwallowed("property_checks.verify_serialization_preservation_property_failed_2", e);
      return {
        property_id: STAGE10_RULE_IDS.PROP_ROUNDTRIP_SERIAL,
        status: "FAIL",
        seed,
        iterations: i + 1,
        counterexample: { value: { amount, unit, serialized }, error: `deserialization failed: ${(e as Error).message}` },
        reasons: [`deserialization error on payload '${serialized}'`],
      };
    }

    if (compareDecimal(deserialized.amount, amount) !== 0 || deserialized.unit !== unit) {
      return {
        property_id: STAGE10_RULE_IDS.PROP_ROUNDTRIP_SERIAL,
        status: "FAIL",
        seed,
        iterations: i + 1,
        counterexample: {
          value: { expected: { amount, unit }, actual: deserialized },
          error: `round-trip discrepancy: expected (${amount}, ${unit}) got (${deserialized.amount}, ${deserialized.unit})`,
        },
        reasons: [`round-trip mismatch: expected (${amount}, ${unit}) got (${deserialized.amount}, ${deserialized.unit})`],
      };
    }
  }

  return {
    property_id: STAGE10_RULE_IDS.PROP_ROUNDTRIP_SERIAL,
    status: "PASS",
    seed,
    iterations,
    reasons: [`verified ${iterations} property iterations: serialization round-trip preserved amount and unit`],
  };
}

export function parsePropertyFailureOutput(toolName: string, output: string): Observation[] {
  const observations: Observation[] = [];
  const lines = output.split(/\r?\n/);
  for (const line of lines) {
    if (line.includes("Falsifiable") || line.includes("Property failed") || line.includes("Counterexample")) {
      observations.push({
        rule: `${toolName.toUpperCase()}-PROPERTY-FAILED`,
        severity: "error",
        message: line.trim(),
        location: null,
      });
    }
  }
  return observations;
}

export const fsCheckAdapter: SensorAdapter = {
  sensor_id: FSCHECK_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config, targets) => ["test", "--config", config, "--", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("FsCheck", exec, [0], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const observations = parsePropertyFailureOutput("FsCheck", exec.stdout + "\n" + exec.stderr);
    return { trust: [], coverage: [], observations };
  },
};

export const fastCheckAdapter: SensorAdapter = {
  sensor_id: FAST_CHECK_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config, targets) => ["run", "--config", config, "--", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("fast-check", exec, [0], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const observations = parsePropertyFailureOutput("fast-check", exec.stdout + "\n" + exec.stderr);
    return { trust: [], coverage: [], observations };
  },
};
