import { describe, expect, it } from "vitest";
import {
  DEFAULT_LIMITS, LIMIT_NAMES, LimitExceededError, enforceLimit, enforceValueLimits, resolveLimits,
} from "../src/index.js";

const alert = (f: () => unknown): LimitExceededError => {
  try { f(); } catch (e) { if (e instanceof LimitExceededError) return e; throw e; }
  throw new Error("expected LIMIT_EXCEEDED, nothing was raised");
};

describe("explicit limits (never silent)", () => {
  it("every limit has a positive default", () => {
    expect(Object.keys(DEFAULT_LIMITS).sort()).toEqual([...LIMIT_NAMES].sort());
    for (const n of LIMIT_NAMES) expect(DEFAULT_LIMITS[n]).toBeGreaterThan(0);
  });
  it("names limit, bound, actual and location", () => {
    const e = alert(() => enforceLimit(DEFAULT_LIMITS, "maxIterations", 11, "createRun"));
    expect([e.code, e.limit, e.max, e.actual, e.where]).toEqual(["LIMIT_EXCEEDED", "maxIterations", 10, 11, "createRun"]);
    expect(e.message).toBe("LIMIT_EXCEEDED: maxIterations at createRun: actual 11 > max 10");
    enforceLimit(DEFAULT_LIMITS, "maxIterations", 10, "at bound is fine");
  });
  it("NaN, Infinity and negatives alert instead of slipping through comparisons", () => {
    for (const v of [NaN, Infinity, -1]) alert(() => enforceLimit(DEFAULT_LIMITS, "maxFiles", v, "x"));
  });
  it("walks values: string length, array length, depth, key count", () => {
    const L = resolveLimits({ maxStringLength: 5, maxArrayLength: 3, maxJsonDepth: 2 });
    expect(alert(() => enforceValueLimits(L, { a: "123456" }, "in")).where).toBe("in.a");
    expect(alert(() => enforceValueLimits(L, { a: [1, 2, 3, 4] }, "in")).limit).toBe("maxArrayLength");
    expect(alert(() => enforceValueLimits(L, { a: { b: { c: 1 } } }, "in")).limit).toBe("maxJsonDepth");
    expect(alert(() => enforceValueLimits(L, { a: 1, b: 2, c: 3, d: 4 }, "in")).where).toBe("in{keys}");
    enforceValueLimits(L, { a: ["x", "y"] }, "in");
  });
  it("rejects invalid overrides", () => {
    expect(() => resolveLimits({ maxFiles: 0 })).toThrow();
    expect(() => resolveLimits({ maxFiles: 1.5 })).toThrow();
    expect(() => resolveLimits({ maxFiles: Infinity })).toThrow();
  });
});
