import { describe, expect, it } from "vitest";
import { resolve } from "node:path";
import { evaluateDesign } from "../src/evaluate.js";
import { computeReceiptDigest } from "../src/registry.js";
import { canonicalJson, fixedClock, hashJson } from "@cdas/core";

describe("Stage 13 Deterministic Execution & Serialization", () => {
  it("produces byte-identical canonical JSON output across consecutive runs", () => {
    const clock = fixedClock("2026-10-20T12:00:00.000Z");
    const absRoot = resolve(process.cwd(), "packages/design");

    const receipt1 = evaluateDesign(absRoot, { clock });
    const receipt2 = evaluateDesign(absRoot, { clock });

    const json1 = canonicalJson(receipt1);
    const json2 = canonicalJson(receipt2);

    expect(json1).toBe(json2);
    expect(hashJson(receipt1)).toBe(hashJson(receipt2));
    expect(receipt1.receipt_id).toBe(receipt2.receipt_id);
    expect(receipt1.source_digest).toBe(receipt2.source_digest);
  });

  it("produces identical computeReceiptDigest across different clock times (D5: created_at omitted from digest)", () => {
    const clock1 = fixedClock("2026-10-20T12:00:00.000Z");
    const clock2 = fixedClock("2026-10-26T18:30:00.000Z");
    const absRoot = resolve(process.cwd(), "packages/design");

    const receipt1 = evaluateDesign(absRoot, { clock: clock1 });
    const receipt2 = evaluateDesign(absRoot, { clock: clock2 });

    expect(receipt1.created_at).not.toBe(receipt2.created_at);
    expect(computeReceiptDigest(receipt1)).toBe(computeReceiptDigest(receipt2));
  });
});
