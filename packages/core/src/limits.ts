import { z } from "zod";

/**
 * Explicit resource/value limits. Exceeding any limit raises LimitExceededError naming the limit,
 * the bound, the actual value and where it happened. Values are never truncated or clamped silently.
 */

export const LIMIT_NAMES = [
  "maxFileBytes", "maxFiles", "maxPathLength", "maxStringLength", "maxArrayLength", "maxJsonDepth",
  "maxIterations", "maxOpenFindings", "maxEvidenceItems", "maxEvidenceFileBytes", "maxArtifactBytes",
  "maxAuditEntries", "maxAuditBytes", "maxRuns", "maxScopePatterns",
] as const;
export type LimitName = (typeof LIMIT_NAMES)[number];

const Bound = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
export const LimitsSchema = z.object(Object.fromEntries(LIMIT_NAMES.map((n) => [n, Bound])) as Record<LimitName, typeof Bound>);
export type Limits = Readonly<Record<LimitName, number>>;

const MiB = 1024 * 1024;
export const DEFAULT_LIMITS: Limits = Object.freeze({
  maxFileBytes: 64 * MiB,          // per SOURCE CODE file only (see codebase.ts); never libraries, models, add-ons or data
  maxFiles: 250_000,               // files / changed files in one binding
  maxPathLength: 4_096,            // any path or glob
  maxStringLength: 65_536,         // any string in a recorded input (reasons, identities, ...)
  maxArrayLength: 250_000,         // any array in a recorded input
  maxJsonDepth: 64,                // nesting depth of a recorded input
  maxIterations: 10,               // ceiling for a run's REPAIR→RETEST budget
  maxOpenFindings: 100_000,        // open findings reported by one phase
  maxEvidenceItems: 10_000,        // evidence refs on one receipt
  maxEvidenceFileBytes: 256 * MiB, // one evidence file
  maxArtifactBytes: 256 * MiB,     // one JSON artifact read back for verification
  maxAuditEntries: 1_000_000,      // entries in one run's audit log
  maxAuditBytes: 512 * MiB,        // size of one run's audit log
  maxRuns: 999_999,                // runs in one store (run id format R-NNNNNN)
  maxScopePatterns: 1_000,         // allow + deny + tools patterns
});

export class LimitExceededError extends Error {
  readonly code = "LIMIT_EXCEEDED";
  constructor(readonly limit: LimitName, readonly max: number, readonly actual: number, readonly where: string) {
    super(`LIMIT_EXCEEDED: ${limit} at ${where}: actual ${actual} > max ${max}`);
    this.name = "LimitExceededError";
  }
}

/** Validate overrides; every limit must be a positive safe integer. */
export function resolveLimits(overrides: Partial<Limits> = {}): Limits {
  return Object.freeze(LimitsSchema.parse({ ...DEFAULT_LIMITS, ...overrides }));
}

/** Throws unless 0 <= actual <= max. Non-finite or negative actuals are also alerts, never passes. */
export function enforceLimit(limits: Limits, name: LimitName, actual: number, where: string): void {
  if (!(Number.isFinite(actual) && actual >= 0 && actual <= limits[name])) throw new LimitExceededError(name, limits[name], actual, where);
}

/** Walk a JSON-like input and enforce string length, array length and depth everywhere in it. */
export function enforceValueLimits(limits: Limits, value: unknown, where: string): void {
  const walk = (v: unknown, path: string, depth: number): void => {
    enforceLimit(limits, "maxJsonDepth", depth, path);
    if (typeof v === "string") enforceLimit(limits, "maxStringLength", v.length, path);
    else if (Array.isArray(v)) {
      enforceLimit(limits, "maxArrayLength", v.length, path);
      v.forEach((x, i) => walk(x, `${path}[${i}]`, depth + 1));
    } else if (v !== null && typeof v === "object") {
      const keys = Object.keys(v);
      enforceLimit(limits, "maxArrayLength", keys.length, `${path}{keys}`);
      for (const k of keys) {
        enforceLimit(limits, "maxStringLength", k.length, `${path}{key}`);
        walk((v as Record<string, unknown>)[k], `${path}.${k}`, depth + 1);
      }
    }
  };
  walk(value, where, 0);
}
