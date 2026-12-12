import { defineConfig } from "vitest/config";
import { join } from "node:path";

// Focused safety tests must not probe or start a real Docker engine.
const temp = process.env.CDAS_TEST_TEMP_ROOT;
if (!temp) throw new Error("CDAS_TEST_TEMP_ROOT is required for Docker queue tests");
export default defineConfig({
  cacheDir: join(temp, "vite-cache"),
  test: {
    include: ["packages/runner/test/docker-queue.test.ts", "packages/runner/test/docker-temp-env.test.ts", "packages/mcp/test/test-temp-cleanup.test.ts"],
    maxWorkers: 1,
    testTimeout: 15000,
  },
});
