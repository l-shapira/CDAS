import { describe, expect, it } from "vitest";
import { parseDriverOutput, RESULT_MARKER } from "../src/index.js";

// (File name is a leftover from a debugging session; it holds the driver-protocol tests. Safe to rename to driver.test.ts.)
describe("driver output protocol", () => {
  it("takes the last marker line and tolerates other output", () => {
    const out = `noise\n${RESULT_MARKER}${JSON.stringify({ groups: [] })}\n`;
    expect(parseDriverOutput(out)).toEqual({ groups: [] });
    expect(parseDriverOutput(`${RESULT_MARKER}{"driver_error":"x"}\n`)).toEqual({ driver_error: "x" });
  });

  it("returns null for missing, truncated or malformed output (never a partial result)", () => {
    expect(parseDriverOutput("")).toBeNull();
    expect(parseDriverOutput(`${RESULT_MARKER}{"groups":[{"id":"shared"`)).toBeNull();
    expect(parseDriverOutput("CDAS_ADVERSARY_RESULT_X {}")).toBeNull();
  });
});
