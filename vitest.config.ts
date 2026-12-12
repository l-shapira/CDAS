import { defineConfig } from "vitest/config";
import { join } from "node:path";
import { loadConfig } from "./packages/mcp/src/config.js";
// Previous content-based test exclusion retained per user instruction:
// import { PATH_EXCLUDED_ENV, pathDependentTestFiles } from "./vitest.path-dependent.ts";
// const pathDependent = pathDependentTestFiles();

export default defineConfig({
  // Vite/Vitest cache is external to the checkout and follows the resolved per-user temp configuration.
  cacheDir: join(loadConfig([], process.env).temp_dir!, "vitest", "cache"),
  // Many tests bind and hash real git repositories; on a loaded Windows machine the 5 s default produces
  // timeouts that are contention, not defects (Stage 4b).
  test: { globalSetup: ["./vitest.global-setup.ts"], setupFiles: ["./vitest.file-setup.ts"], reporters: ["default", "./vitest.not-tested-reporter.ts"], include: ["packages/*/test/**/*.test.ts", "tests/**/*.test.ts"], exclude: ["**/node_modules/**"], testTimeout: 60000, hookTimeout: 60000 },
});
