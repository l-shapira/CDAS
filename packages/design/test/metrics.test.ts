import { describe, expect, it } from "vitest";
import { ModuleGraph, parseModule } from "@cdas/repo-intel";
import { computeStructuralMetrics, countCyclomaticComplexity } from "../src/metrics.js";

describe("Stage 13 Structural Metrics", () => {
  it("computes cyclomatic complexity across branching constructs", () => {
    const mod = parseModule(
      "sample.ts",
      `
      export function complexFn(x: number, y: boolean, z: string | null) {
        if (x > 10) {
          for (let i = 0; i < 5; i++) {
            if (y && z) {
              return 1;
            }
          }
        } else if (x === 0) {
          return 0;
        }
        return z ?? "default";
      }
      `,
      "production",
    );

    const fn = mod.functions.get("complexFn");
    expect(fn).toBeDefined();
    const cc = countCyclomaticComplexity(fn!);
    expect(cc).toBe(7);
  });

  it("computes Ca, Ce, instability, and change amplification on dependency graphs", () => {
    // Linear chain: A -> B -> C
    const modA = parseModule("a.ts", `import { b } from "./b.js"; export const a = 1;`, "production");
    const modB = parseModule("b.ts", `import { c } from "./c.js"; export const b = 2;`, "production");
    const modC = parseModule("c.ts", `export const c = 3;`, "production");
    const graph = new ModuleGraph([modA, modB, modC]);

    const result = computeStructuralMetrics(graph);
    expect(result.overall.total_modules).toBe(3);

    const metricA = result.modules.find((m) => m.path === "a.ts")!;
    const metricB = result.modules.find((m) => m.path === "b.ts")!;
    const metricC = result.modules.find((m) => m.path === "c.ts")!;

    // A imports B: Ce=1, Ca=0 -> Instability = 1.0. Downstream dependents = 0.
    expect(metricA.ce).toBe(1);
    expect(metricA.ca).toBe(0);
    expect(metricA.instability).toBe(1);
    expect(metricA.change_amplification).toBe(0);

    // B imports C, imported by A: Ce=1, Ca=1 -> Instability = 0.5. Downstream dependents = 1 (A).
    expect(metricB.ce).toBe(1);
    expect(metricB.ca).toBe(1);
    expect(metricB.instability).toBe(0.5);
    expect(metricB.change_amplification).toBe(1);

    // C imported by B: Ce=0, Ca=1 -> Instability = 0. Downstream dependents = 2 (B, A).
    expect(metricC.ce).toBe(0);
    expect(metricC.ca).toBe(1);
    expect(metricC.instability).toBe(0);
    expect(metricC.change_amplification).toBe(2);

    // Maximum dependency depth: A -> B -> C = length 2
    expect(result.overall.dependency_depth).toBe(2);
  });

  it("handles cyclic dependency graphs by detecting cycles and computing condensed DAG depth", () => {
    // Cycle: X -> Y -> X, plus W -> X
    const modW = parseModule("w.ts", `import { x } from "./x.js"; export const w = 0;`, "production");
    const modX = parseModule("x.ts", `import { y } from "./y.js"; export const x = 1;`, "production");
    const modY = parseModule("y.ts", `import { x } from "./x.js"; export const y = 2;`, "production");
    const modZ = parseModule("z.ts", `export const z = 3;`, "production"); // isolated
    const graph = new ModuleGraph([modW, modX, modY, modZ]);

    const result = computeStructuralMetrics(graph);
    expect(result.overall.total_modules).toBe(4);
    expect(result.overall.has_cycles).toBe(true);
    expect(result.overall.cycles.length).toBe(1);
    expect(result.overall.cycles[0]).toContain("x.ts");
    expect(result.overall.cycles[0]).toContain("y.ts");

    // Condensed depth: W -> (X,Y component) has depth 1
    expect(result.overall.dependency_depth).toBe(1);
  });
});
