import { describe, expect, it } from "vitest";
import { computeAttackSurfaceComplexity } from "../src/attack-surface.js";
import type { Inventory } from "@cdas/repo-intel";

describe("Stage 13 Attack Surface Complexity", () => {
  it("calculates attack surface score from inventory and trust crossings", () => {
    const mockInventory = {
      endpoints: [
        { endpoint_id: "ep1", kind: "http", method: "GET", path: "/api/user", origin: "production" },
        { endpoint_id: "ep2", kind: "http", method: "POST", path: "/api/order", origin: "production" },
      ],
      consumers: [
        { consumer_id: "c1", framework: "sqs", source: "order-queue", origin: "production" },
      ],
    } as unknown as Inventory;

    // raw = 2*2 + 2*5 + 1*3 + 2*3 + 1*4 = 4 + 10 + 3 + 6 + 4 = 27
    // normalized = 100 - 27 = 73.00
    const result = computeAttackSurfaceComplexity(mockInventory, 2, 1);
    expect(result.total_endpoints).toBe(2);
    expect(result.unverified_endpoints).toBe(2);
    expect(result.total_consumers).toBe(1);
    expect(result.trust_boundary_crossings).toBe(2);
    expect(result.unresolved_flows).toBe(1);
    expect(result.raw_score).toBe(27);
    expect(result.normalized_score).toBe(73);
  });

  it("fails closed when inventory is null with normalized score 0", () => {
    const result = computeAttackSurfaceComplexity(null, 0, 0);
    expect(result.raw_score).toBe(-1);
    expect(result.normalized_score).toBe(0);
  });
});
