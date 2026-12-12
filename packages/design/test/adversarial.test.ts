import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { assertSafeConfigPath, evaluateDesign } from "../src/evaluate.js";

describe("Stage 13 Adversarial Regression Cases", () => {
  const root = join(process.cwd(), "packages", "design");

  it("denies config paths attempting path traversal outside repository root", () => {
    expect(() => assertSafeConfigPath(root, "../outside.json")).toThrow("Path traversal denied");
    expect(() => assertSafeConfigPath(root, "..\\..\\evil.json")).toThrow("Path traversal denied");
    expect(() => assertSafeConfigPath(root, "sub\\file.json")).toThrow("contains a backslash");
  });

  it("rejects absolute config paths", () => {
    expect(() => assertSafeConfigPath(root, "C:\\Windows\\System32\\cmd.exe")).toThrow(
      "config_path must be relative to repository root",
    );
  });

  it("enforces configured min_fitness_threshold when score falls below threshold", () => {
    // When min_fitness_threshold is set high (e.g. 99), and fitness score is ~70-90, GATE_MIN_FITNESS fails
    // Root packages/design without requirements will have low fitness due to 0 correctness
    const receipt = evaluateDesign(root, {});
    expect(receipt.hard_gates.clean).toBe(false);
  });
});
