import { describe, expect, it } from "vitest";
import { resolve } from "node:path";
import { evaluateDesign } from "../src/evaluate.js";
import { STAGE_14_RELEASE_GATE_INVARIANT } from "../src/schemas.js";
import { fixedClock } from "@cdas/core";

describe("Stage 13 / Stage 14 Separation Invariant", () => {
  it("enforces releaseAuthorization = 'BLOCKED_PENDING_STAGE_14' on all receipts", () => {
    const absRoot = resolve(process.cwd(), "packages/design");
    const receipt = evaluateDesign(absRoot, {
      clock: fixedClock("2026-10-20T00:00:00.000Z"),
    });

    expect(receipt.releaseAuthorization).toBe("BLOCKED_PENDING_STAGE_14");
    expect(receipt.releaseAuthorization).toBe(STAGE_14_RELEASE_GATE_INVARIANT);
  });
});
