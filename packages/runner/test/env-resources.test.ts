import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, rmSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { discoverEnvironment } from "../src/env-discover.js";
import { planEnvironmentRecipe } from "../src/env-recipe.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { createResourceMeasurement, estimateEnvironmentResources, loadResourceMeasurements, recordResourceMeasurement, validateResourceMeasurement } from "../src/env-resources.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";

function nodeRecipe() {
  const files = { "package.json": JSON.stringify({ name: "resource-fixture", version: "1.0.0", engines: { node: ENV_DEFAULTS.node.version } }) };
  const discovery = discoverEnvironment({ paths: Object.keys(files), read: (path) => files[path as keyof typeof files] ?? null });
  const plan = planEnvironmentRecipe(resolveEnvironment(discovery));
  if (!plan.recipe) throw new Error("test recipe should resolve");
  return plan.recipe;
}

describe("Stage 15c deterministic resource sizing", () => {
  it("uses the central ceilings and gives repeatable policy-bounded estimates", () => {
    const input = { recipe: nodeRecipe(), snapshotBytes: 2_000_000, fetchedArtifactBytes: 1_000_000, expectedOutputBytes: 8_000_000 };
    const first = estimateEnvironmentResources(input);
    expect(first).toEqual(estimateEnvironmentResources(input));
    expect(first.source).toBe("policy-default");
    expect(first.limits).toMatchObject({ memory_mb: 2048, cpus: 1, pids: 128, tmpfs_mb: 72, timeout_ms: 3_600_000 });
    expect(first.limitations).toEqual([]);
  });

  it("uses matching history only after the documented minimum and ignores malformed evidence", () => {
    const input = { recipe: nodeRecipe(), snapshotBytes: 1, fetchedArtifactBytes: 1, expectedOutputBytes: 1 };
    const base = estimateEnvironmentResources(input);
    const measurement = (n: number) => createResourceMeasurement({ toolchain_hash: base.toolchain_hash, workload_hash: base.workload_hash, measured_at: `2026-10-2${n}T00:00:00Z`, peak_memory_mb: 100 + n, peak_pids: 20 + n, peak_tmpfs_mb: 30 + n, elapsed_ms: 1000 * n });
    const records = [measurement(1), measurement(2), measurement(3)];
    expect(records.every(validateResourceMeasurement)).toBe(true);
    expect(estimateEnvironmentResources({ ...input, measurements: records })).toMatchObject({ source: "historical-measurements", historical_samples: 3, estimated: { memory_mb: 103, pids: 23, tmpfs_mb: 33, timeout_ms: 6000 } });
    expect(estimateEnvironmentResources({ ...input, measurements: [records[0]!, { ...records[1], peak_pids: -1 }, records[2]!] })).toMatchObject({ source: "policy-default", historical_samples: 2 });
  });

  it("rejects unsupported parallelism and flags estimates beyond CDAS ceilings instead of silently clamping", () => {
    const input = { recipe: nodeRecipe(), snapshotBytes: 1, fetchedArtifactBytes: 1, expectedOutputBytes: 400_000_000 };
    expect(() => estimateEnvironmentResources({ ...input, jobs: 5 })).toThrow(/jobs must be an integer/);
    expect(estimateEnvironmentResources(input).limitations).toEqual(expect.arrayContaining([expect.stringContaining("exceeds central ceiling")]));
  });

  it("persists and reloads historical resource measurements under CDAS_CACHE_ROOT/measurements/", () => {
    const dir = testTempPath(import.meta.url, "resource-measurements-test");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const input = { recipe: nodeRecipe(), snapshotBytes: 1, fetchedArtifactBytes: 1, expectedOutputBytes: 1 };
    const base = estimateEnvironmentResources(input);
    for (const n of [1, 2, 3]) {
      recordResourceMeasurement(dir, createResourceMeasurement({
        toolchain_hash: base.toolchain_hash,
        workload_hash: base.workload_hash,
        measured_at: `2026-10-2${n}T00:00:00Z`,
        peak_memory_mb: 120 + n,
        peak_pids: 25 + n,
        peak_tmpfs_mb: 35 + n,
        elapsed_ms: 1500 * n,
      }));
    }
    const loaded = loadResourceMeasurements(dir, base.toolchain_hash, base.workload_hash);
    expect(loaded).toHaveLength(3);
    expect(estimateEnvironmentResources({ ...input, measurements: loaded }).source).toBe("historical-measurements");
  });
});
