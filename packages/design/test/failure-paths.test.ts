import { describe, expect, it } from "vitest";
import { ModuleGraph, parseModule } from "@cdas/repo-intel";
import { enumerateFailurePaths } from "../src/failure-paths.js";
import { FAILURE_CATEGORIES, type FailurePathConfig } from "../src/schemas.js";

describe("Stage 13 Failure-Path Analysis", () => {
  const defaultConfig: FailurePathConfig = {
    max_depth: 10,
    max_paths_per_entry: 100,
    required_categories: [...FAILURE_CATEGORIES],
  };

  it("enumerates all 12 failure categories across entry modules with AST recovery", () => {
    const modEndpoint = parseModule(
      "src/endpoints/payment.ts",
      `
      export function handlePayment(req: any) {
        try {
          return process(req);
        } catch (e) {
          logError(e);
          throw e;
        }
      }
      `,
      "production",
    );
    const graph = new ModuleGraph([modEndpoint]);

    const result = enumerateFailurePaths(graph, defaultConfig);
    expect(result.paths_enumerated).toBe(12);
    expect(result.completeness).toBe("EXHAUSTIVE");
    expect(result.clean).toBe(true);
    expect(result.gateResult.status).toBe("PASS");
    for (const cat of FAILURE_CATEGORIES) {
      expect(result.category_coverage[cat]).toBe(1);
    }
  });

  it("does not assume recovery for function-bearing module without AST try-catch", () => {
    const modWrite = parseModule(
      "src/endpoints/mutate.ts",
      `
      export function executeWrite(data: any) {
        // Has a function, but NO try-catch or error handling
        return db.insert(data);
      }
      `,
      "production",
    );
    const graph = new ModuleGraph([modWrite]);

    const result = enumerateFailurePaths(graph, defaultConfig);
    expect(result.paths_enumerated).toBe(12);
    // Unhandled partial write must be detected because there is no AST error handling
    expect(result.unhandled_critical_paths).toBeGreaterThan(0);
    expect(result.clean).toBe(false);
    expect(result.gateResult.status).toBe("FAIL");
    expect(result.gateResult.reason).toContain("unhandled critical failure path(s) detected without AST recovery");
  });

  it("flags BOUNDED_PARTIAL when path limit is reached", () => {
    const mod1 = parseModule(
      "endpoints/e1.ts",
      `export function e1() { try { return 1; } catch (e) { return 0; } }`,
      "production",
    );
    const mod2 = parseModule(
      "endpoints/e2.ts",
      `export function e2() { try { return 2; } catch (e) { return 0; } }`,
      "production",
    );
    const graph = new ModuleGraph([mod1, mod2]);

    const tightConfig: FailurePathConfig = {
      max_depth: 5,
      max_paths_per_entry: 2, // limit is 2 paths per entry
      required_categories: [...FAILURE_CATEGORIES],
    };

    const result = enumerateFailurePaths(graph, tightConfig);
    expect(result.completeness).toBe("BOUNDED_PARTIAL");
    expect(result.clean).toBe(false);
    expect(result.gateResult.status).toBe("INCONCLUSIVE");
    expect(result.gateResult.reason).toContain("analysis is BOUNDED_PARTIAL, not exhaustive");
  });

  it("flags BOUNDED_PARTIAL when depth limit is reached without path limit exhaustion", () => {
    // Chain: entry -> dep1 -> dep2 -> dep3
    const modEntry = parseModule(
      "endpoints/start.ts",
      `import { step1 } from "./dep1.js"; export function start() { try { return step1(); } catch (e) { return 0; } }`,
      "production",
    );
    const modDep1 = parseModule(
      "endpoints/dep1.ts",
      `import { step2 } from "./dep2.js"; export function step1() { return step2(); }`,
      "production",
    );
    const modDep2 = parseModule(
      "endpoints/dep2.ts",
      `import { step3 } from "./dep3.js"; export function step2() { return step3(); }`,
      "production",
    );
    const modDep3 = parseModule(
      "endpoints/dep3.ts",
      `export function step3() { return "done"; }`,
      "production",
    );
    const graph = new ModuleGraph([modEntry, modDep1, modDep2, modDep3]);

    const depthBoundConfig: FailurePathConfig = {
      max_depth: 1, // shallow depth: stops before reaching dep3
      max_paths_per_entry: 100, // plenty of path budget
      required_categories: ["timeout"],
    };

    const result = enumerateFailurePaths(graph, depthBoundConfig);
    expect(result.completeness).toBe("BOUNDED_PARTIAL");
    expect(result.clean).toBe(false);
    expect(result.gateResult.status).toBe("INCONCLUSIVE");
  });
});
